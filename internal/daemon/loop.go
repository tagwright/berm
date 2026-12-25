// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tagwright/core/runtime"

	"github.com/tagwright/berm/internal/delivery"
	"github.com/tagwright/berm/internal/label"
	"github.com/tagwright/berm/internal/peerauth"
	"github.com/tagwright/berm/internal/resolve"
	"github.com/tagwright/berm/internal/wire"
)

// runLoop is the event-driven control loop. It watches the runtime for
// lifecycle events and acts on each: a started volume-mode container is pushed
// its secrets (the daemon writes into the shared tmpfs volume, whose manifest is
// the ready signal); a started client-mode container is registered for the
// client-fetch timeout; a stopped or destroyed container has its in-flight state
// cleared. Client- and hook-mode containers are otherwise pull-driven (their
// wrapper or the OCI hook fetches), so the loop never pushes to them.
//
// The loop reconnects with backoff if the watch stream ends before ctx is
// cancelled, so a runtime socket blip does not silently stop the daemon
// reacting to new containers.
func (d *Daemon) runLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		d.watchOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// watchOnce runs one Watch subscription to completion (its end, or ctx cancel).
func (d *Daemon) watchOnce(ctx context.Context) {
	events, errs := d.rt.Watch(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case err, ok := <-errs:
			if !ok {
				return
			}
			if err != nil {
				d.log.Warn("runtime watch error", "err", err.Error())
			}
		case ev, ok := <-events:
			if !ok {
				return
			}
			d.handleEvent(ctx, ev)
		}
	}
}

// runReconcile periodically populates volume-mode containers whose shared tmpfs
// volume is missing its manifest (the ready signal). It closes a gap the event
// watch alone cannot: the runtime emits no create event through core, so a
// volume-mode container that has been CREATED but whose START is gated cannot be
// populated on a start event, because that start never happens. This is exactly
// the shipped volume deploy topology (a waiter blocks on the manifest, and the
// app depends_on the waiter's clean completion): the app is created up front by
// compose, then waits, and its start is what the waiter blocks on, so without
// this reconcile the manifest never appears and the deploy deadlocks.
//
// The reconcile is idempotent and quiet: it acts on a container only when the
// manifest is absent, so a volume it has already populated is skipped, and it
// resolves labels against berm.yml but does not alert on a validation failure
// here (the start-event path owns alerting), to avoid an alert every interval.
// It does record the failure as a standing error for `berm healthz`.
// It populates only volume-mode containers whose named volume the operator
// mounted into the daemon, which is the same precondition start-event delivery
// needs, so it never touches a container it could not already serve.
func (d *Daemon) runReconcile(ctx context.Context) {
	if d.reconcileEvery <= 0 {
		return
	}
	d.reconcilePass(ctx)
	t := time.NewTicker(d.reconcileEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.reconcilePass(ctx)
		}
	}
}

// reconcilePass runs one reconcile and beats the heartbeat only if it completed.
// The beat advances solely while the reconcile goroutine is genuinely running
// and the runtime answers. A pass that hangs (a wedged runtime socket, say)
// never reaches the beat, and neither does one whose container listing failed
// (the Docker API gone), so the heartbeat goes stale and `berm healthz` reports
// the daemon unhealthy though its PID lives on. The reason for a failed listing
// is published, so healthz can say it once the beat is stale.
func (d *Daemon) reconcilePass(ctx context.Context) {
	err := d.reconcileVolumes(ctx)
	d.checkSetup()
	if err != nil {
		d.writeReport(runtimeErrorFile, []string{strings.Join(strings.Fields(err.Error()), " ")})
		return
	}
	d.writeReport(runtimeErrorFile, nil)
	d.beat()
}

// reconcileVolumes lists every container and populates any volume-mode berm
// container whose shared volume is mounted into the daemon but is missing its
// manifest. It is List-driven (labels and state come back with the listing, so
// no per-container inspect), and it resolves and decrypts only for the volume
// containers that still need populating.
//
// A failed listing is returned, so the caller does not beat the heartbeat for a
// pass that saw nothing. A container whose labels or sources do not resolve is
// skipped and recorded as a standing error, published beside the delivery
// errors for `berm healthz` and cleared when the error goes or the container
// does. Every other container is still served.
func (d *Daemon) reconcileVolumes(ctx context.Context) error {
	began := d.now()
	containers, err := d.rt.List(ctx)
	if err != nil {
		d.log.Warn("reconcile list failed", "err", err.Error())
		return err
	}
	live := make(map[string]struct{}, len(containers))
	standing := map[string]deliveryFailure{}
	inUse := map[string]bool{}
	for _, c := range containers {
		live[c.ID] = struct{}{}
		// A hook-mode container may carry its config in annotations only, which the
		// listing does not show. What it was given before is in the ledger.
		if rec, ok := d.ledger.Record(c.ID); ok {
			for name := range rec.Sources {
				inUse[name] = true
			}
		}
		svc, err := peerauth.ServiceName(c)
		if err != nil {
			standing[c.ID] = deliveryFailure{service: containerLabelName(c), class: label.ClassCrossPrefixConflict.String()}
			continue
		}
		plan, rerr := resolve.Resolve(resolve.Input{
			Labels:          c.Labels,
			ContainerID:     c.ID,
			Service:         svc,
			Config:          d.berm,
			DefaultDelivery: d.defDeliv,
		})
		// A validation error: the start-event path alerts it, so reconcile stays
		// quiet to avoid an alert every interval, but it records the error so it
		// stands in the health report until it is fixed.
		if rerr != nil {
			standing[c.ID] = deliveryFailure{service: svc, class: errorClass(rerr)}
			continue
		}
		if plan == nil {
			continue // not berm-enabled
		}
		for _, f := range plan.Files {
			inUse[f.Source] = true
		}
		for _, r := range plan.Renders {
			inUse[r.Source] = true
		}
		for _, e := range plan.Env {
			inUse[e.Source] = true
		}
		if plan.Mechanism != delivery.MechVolume {
			continue
		}
		volName, verr := volumeName(c, plan.Service)
		if verr != nil {
			standing[c.ID] = deliveryFailure{service: plan.Service, class: errorClass(verr)}
			continue
		}
		mountPath := filepath.Join(d.volRoot, volName)
		// Only a volume the operator mounted into the daemon can be written. One
		// that is not mounted can never be filled, and a container whose start waits
		// for its manifest never starts to be alerted, so it is reported here.
		if _, err := os.Stat(mountPath); err != nil {
			standing[c.ID] = deliveryFailure{service: plan.Service, class: "volume_not_mounted"}
			continue
		}
		// Skip a volume already populated: the manifest is the ready signal, so
		// its presence means this container has been served. A source that
		// changed since is not rewritten here: berm does not reload a delivered
		// secret, and `berm stale` reports the difference.
		manifestPath := filepath.Join(mountPath, filepath.Base(wire.DefaultManifestPath))
		if manifestThere(manifestPath) {
			d.populating.forget(c.ID)
			d.clearIfDelivered(c.ID, plan.ToDelivery(), manifestPath)
			continue
		}
		if d.populating.first(c.ID, c.State) {
			d.log.Info("reconcile: populating a volume that has no manifest", "container", c.ID, "service", plan.Service, "state", c.State)
		}
		d.pushVolume(ctx, plan, c)
	}
	for _, id := range d.fails.sync(standing, live, began) {
		d.log.Warn("standing label or source error", "container", id.id, "service", id.service, "class", id.class)
	}
	d.populating.retain(live)
	d.inUse = inUse
	d.sockNotes = d.socketNotes(containers)
	return nil
}

// errorClass names a failure by its class token: the label class of a
// classified validation error, else the delivery class from failureClass.
func errorClass(err error) string {
	if le, ok := label.AsError(err); ok {
		return le.Class.String()
	}
	return failureClass(err)
}

// containerLabelName names a container for a standing error when its berm.name
// labels conflict, so no resolved service name exists: the compose service, else
// the container name.
func containerLabelName(c runtime.Container) string {
	if c.Service != "" {
		return c.Service
	}
	return strings.TrimPrefix(c.Name, "/")
}

// handleEvent dispatches one lifecycle event.
func (d *Daemon) handleEvent(ctx context.Context, ev runtime.Event) {
	switch ev.Type {
	case runtime.EventStart:
		// A start is a fresh chance (the operator may have fixed the key and
		// restarted), so it drops a failed volume delivery and retries at once.
		d.fails.started(ev.ID)
		d.handleStart(ctx, ev.ID)
	case runtime.EventStop, runtime.EventDie, runtime.EventDestroy:
		d.tracker.cancel(ev.ID)
		if ev.Type == runtime.EventDestroy {
			if err := d.ledger.Forget(ev.ID); err != nil {
				d.log.Error("forget destroyed container in ledger failed", "container", ev.ID, "err", err.Error())
			}
			d.sticky.clear(ev.ID)
			d.fails.clear(ev.ID)
		}
	}
}

// handleStart resolves a started container and acts by its mechanism. A
// non-berm container resolves to a nil plan and is ignored. A validation failure
// is skip-and-alert. A volume-mode container is pushed its secrets; a
// client-mode container is registered for the fetch timeout; a hook-mode
// container is left for the OCI hook to fetch.
func (d *Daemon) handleStart(ctx context.Context, containerID string) {
	c, err := d.rt.Inspect(ctx, containerID)
	if err != nil {
		d.log.Warn("inspect started container failed", "container", containerID, "err", err.Error())
		return
	}

	svc, err := peerauth.ServiceName(c)
	if err != nil {
		// A container whose identity is ambiguous (conflicting berm.name across
		// prefixes) is a config error, not a secret: alert without a value.
		d.log.Warn("service identity failed", "container", containerID, "err", err.Error())
		return
	}

	plan, rerr := resolve.Resolve(resolve.Input{
		Labels:          c.Labels,
		ContainerID:     c.ID,
		Service:         svc,
		Config:          d.berm,
		DefaultDelivery: d.defDeliv,
	})
	if rerr != nil {
		d.alertValidation(ctx, c.ID, svc, rerr)
		return
	}
	if plan == nil {
		return // not berm-enabled
	}

	switch plan.Mechanism {
	case delivery.MechVolume:
		d.pushVolume(ctx, plan, c)
	case delivery.MechClient:
		d.tracker.expect(c.ID, svc)
	case delivery.MechHook:
		// Pull-driven: the OCI pre-start hook fetches. The loop does not push.
	}
}

// pushVolume writes a volume-mode plan into the container's shared tmpfs named
// volume and records the injection. The daemon-side mount path for the volume is
// <VolumeMountRoot>/<volume name>, where the volume name is berm.volume or the
// default berm-<service>. The write goes through delivery.ApplyVolume, which
// writes the manifest last and atomically as the waiter's ready signal, and
// which refuses a non-tmpfs target. The per-container in-flight lock serializes
// a rapid restart's two starts.
func (d *Daemon) pushVolume(ctx context.Context, plan *resolve.Plan, c runtime.Container) {
	unlock := d.locks.lock(c.ID)
	defer unlock()

	volName, verr := volumeName(c, plan.Service)
	if verr != nil {
		d.alertValidation(ctx, c.ID, plan.Service, verr)
		return
	}
	mountPath := filepath.Join(d.volRoot, volName)
	dplan := plan.ToDelivery()

	now := d.now()
	// A delivery that already failed for this exact source state is left alone
	// until the source changes or the backoff passes, so a standing failure is
	// not decrypted, alerted and logged on every reconcile tick.
	sig := d.sourceSignature(dplan)
	if d.fails.hold(c.ID, sig, now, d.retryBackoff) {
		return
	}
	had := manifestThere(filepath.Join(mountPath, filepath.Base(wire.DefaultManifestPath)))
	if err := delivery.ApplyVolume(ctx, dplan, d.opener, mountPath, now); err != nil {
		if d.fails.record(c.ID, plan.Service, failureClass(err), sig, had, now) {
			d.alertValidation(ctx, c.ID, plan.Service, err)
		}
		d.writeDeliveryErrors()
		return
	}

	// Record from a freshly built manifest (hashes the ciphertext, no decrypt),
	// the same manifest ApplyVolume wrote into the volume.
	m, err := delivery.BuildManifest(dplan, d.opener, now)
	if err != nil {
		d.log.Error("build manifest for ledger failed", "container", c.ID, "err", err.Error())
		return
	}
	d.recordInjection(m)
	d.writeDeliveryErrors()
}

// manifestThere reports whether a volume holds a manifest. An app can put anything
// in its place, so only a plain file counts and a link is not followed, as in
// delivery.ReadManifest. berm then fills the volume, and its own manifest replaces
// what is there.
func manifestThere(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

// volumeName resolves the tmpfs mount name for volume mode: the berm.volume
// label under either recognized prefix, else the default berm-<service>. The
// result is checked to be one path component, so joining it under the volume
// mount root can never reach outside that root. A label value is already
// checked at parse time; the check here also covers the default name, whose
// service part comes from berm.name. A failure is a ClassMalformed label error.
func volumeName(c runtime.Container, service string) (string, error) {
	name := "berm-" + service
	if v := c.Labels["berm.volume"]; v != "" {
		name = v
	} else if v := c.Labels["tagwright.secret.volume"]; v != "" {
		name = v
	}
	if err := label.CheckVolumeName(name); err != nil {
		return "", err
	}
	return name, nil
}
