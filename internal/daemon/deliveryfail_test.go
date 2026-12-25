// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tagwright/core/runtime"
	"github.com/tagwright/core/runtime/runtimetest"

	"github.com/tagwright/berm/internal/backend"
	"github.com/tagwright/berm/internal/config"
	"github.com/tagwright/berm/internal/delivery"
	"github.com/tagwright/berm/internal/peerauth"
	"github.com/tagwright/berm/internal/wire"
)

// standingFailOpener is an Opener whose decrypt always fails and whose ciphertext
// hash the test controls, so a delivery failure and a "source changed" event can
// be driven without sops or age.
type standingFailOpener struct {
	mu    sync.Mutex
	opens int
	hash  string
}

func (o *standingFailOpener) OpenSource(context.Context, string) (backend.Opened, error) {
	o.mu.Lock()
	o.opens++
	o.mu.Unlock()
	return nil, fmt.Errorf("open: %w", backend.ErrDecrypt)
}

func (o *standingFailOpener) SourceCipherHash(string) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.hash, nil
}

func (o *standingFailOpener) setHash(h string) {
	o.mu.Lock()
	o.hash = h
	o.mu.Unlock()
}

func (o *standingFailOpener) openCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.opens
}

type failFixture struct {
	d      *Daemon
	rt     *runtimetest.Runtime
	op     *standingFailOpener
	sink   *fakeSink
	logs   *bytes.Buffer
	now    *time.Time
	hbPath string
	mount  string
}

func newFailFixture(t *testing.T) *failFixture {
	t.Helper()
	op := &standingFailOpener{hash: "h1"}
	cfg := &config.Config{
		Sources: map[string]config.Source{
			"webapp": {File: "/nonexistent/webapp.sops.env", Format: "dotenv"},
		},
	}
	rt := newFakeRuntime()
	addContainer(rt, runtime.Container{
		ID: "cid-webapp", Name: "/webapp", Service: "webapp", State: "running",
		Labels: map[string]string{
			"berm.enable":           "true",
			"berm.delivery":         "volume",
			"berm.file.pgpass.from": "DB_PASSWORD",
		},
	})
	volRoot := tmpfsDir(t)
	mount := filepath.Join(volRoot, "berm-webapp")
	if err := os.MkdirAll(mount, 0o755); err != nil {
		t.Fatal(err)
	}
	hb := filepath.Join(t.TempDir(), "hb", "heartbeat")

	clock := time.Unix(1735689600, 0).UTC()
	logs := &bytes.Buffer{}
	sink := &fakeSink{}
	f := &failFixture{rt: rt, op: op, sink: sink, logs: logs, now: &clock, hbPath: hb, mount: mount}
	d, err := New(Config{
		Runtime: rt, Berm: cfg, Opener: op, Sink: sink,
		VolumeMountRoot:   volRoot,
		LedgerPath:        filepath.Join(t.TempDir(), "ledger.json"),
		HeartbeatPath:     hb,
		ReconcileInterval: -1,
		Clock:             func() time.Time { return *f.now },
		Logger:            slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	f.d = d
	return f
}

// TestReconcileFailedDeliveryDoesNotStorm pins the reconcile storm: a volume
// delivery that fails (here a decrypt failure) was retried, alerted and logged
// on every 2s tick. It must alert and log once, not retry while the source is
// unchanged and the backoff has not elapsed, retry at once when the source's
// ciphertext changes, and retry after the backoff.
func TestReconcileFailedDeliveryDoesNotStorm(t *testing.T) {
	f := newFailFixture(t)
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		*f.now = f.now.Add(2 * time.Second)
		f.d.reconcileVolumes(ctx)
	}
	if got := f.op.openCount(); got != 1 {
		t.Errorf("opens over 5 ticks = %d, want 1", got)
	}
	if got := f.sink.count(); got != 1 {
		t.Errorf("alerts over 5 ticks = %d, want 1", got)
	}
	if got := strings.Count(f.logs.String(), "injection failed"); got != 1 {
		t.Errorf("ERROR lines over 5 ticks = %d, want 1", got)
	}

	// A changed source retries at once, and a changed source is a new failure
	// so it alerts again.
	f.op.setHash("h2")
	f.d.reconcileVolumes(ctx)
	if got := f.op.openCount(); got != 2 {
		t.Errorf("opens after the source changed = %d, want 2", got)
	}

	// Past the backoff the same unchanged source is retried, quietly.
	*f.now = f.now.Add(DefaultDeliveryRetryBackoff + time.Second)
	alertsBefore := f.sink.count()
	f.d.reconcileVolumes(ctx)
	if got := f.op.openCount(); got != 3 {
		t.Errorf("opens after the backoff = %d, want 3", got)
	}
	if got := f.sink.count(); got != alertsBefore {
		t.Errorf("a same-failure retry alerted again: %d -> %d", alertsBefore, got)
	}
}

// TestDeliveryFailureIsPublishedForHealthz pins that a standing delivery error
// reaches the file `berm healthz` reads, and that it clears once the container
// is destroyed.
func TestDeliveryFailureIsPublishedForHealthz(t *testing.T) {
	f := newFailFixture(t)
	ctx := context.Background()

	f.d.reconcileVolumes(ctx)
	f.d.beat()
	errs, err := ReadDeliveryErrors(f.hbPath)
	if err != nil {
		t.Fatalf("ReadDeliveryErrors: %v", err)
	}
	if len(errs) != 1 || !strings.Contains(errs[0], "webapp") || !strings.Contains(errs[0], "decrypt_failed") {
		t.Fatalf("delivery errors = %q, want one line naming webapp and decrypt_failed", errs)
	}

	f.d.handleEvent(ctx, runtime.Event{Type: runtime.EventDestroy, ID: "cid-webapp"})
	f.d.beat()
	errs, err = ReadDeliveryErrors(f.hbPath)
	if err != nil || len(errs) != 0 {
		t.Fatalf("after destroy: errs=%q err=%v, want none", errs, err)
	}
}

// TestReconcileLogsPopulatingOncePerContainerAndCause pins that the notice that
// a volume with no manifest is being populated is logged once for a container
// whose delivery keeps failing, not on every 2s tick, and again when the cause
// changes (here the container's state).
func TestReconcileLogsPopulatingOncePerContainerAndCause(t *testing.T) {
	f := newFailFixture(t)
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		*f.now = f.now.Add(2 * time.Second)
		f.d.reconcileVolumes(ctx)
	}
	if got := strings.Count(f.logs.String(), "populating"); got != 1 {
		t.Errorf("populating lines over 5 ticks = %d, want 1", got)
	}

	f.rt.Containers[0].State = "restarting"
	f.d.reconcileVolumes(ctx)
	f.d.reconcileVolumes(ctx)
	if got := strings.Count(f.logs.String(), "populating"); got != 2 {
		t.Errorf("populating lines after the state changed = %d, want 2", got)
	}
}

// TestDeliveryFailureClearsWhenContainerGoes pins that a standing delivery
// failure leaves the report when its container is removed, even if no destroy
// event reached the daemon (a dropped watch, say).
func TestDeliveryFailureClearsWhenContainerGoes(t *testing.T) {
	f := newFailFixture(t)
	ctx := context.Background()

	f.d.reconcileVolumes(ctx)
	f.d.beat()
	if errs, _ := ReadDeliveryErrors(f.hbPath); len(errs) != 1 {
		t.Fatalf("delivery errors = %q, want one", errs)
	}
	f.rt.Containers = nil
	f.d.reconcileVolumes(ctx)
	f.d.beat()
	if errs, err := ReadDeliveryErrors(f.hbPath); err != nil || len(errs) != 0 {
		t.Errorf("after the container went: errs=%q err=%v, want none", errs, err)
	}
}

// TestFailedRequestStandsUntilServed pins that in client and hook mode a request
// berm could not serve is published for healthz. berm has nothing to retry there,
// so with a wrong key every app failed while healthz said healthy. It stands
// through the container's own start event, which can arrive after the request,
// and through later passes, until the container is served or gone.
func TestFailedRequestStandsUntilServed(t *testing.T) {
	const cid = "cid-webapp"
	for _, mode := range []string{"client", "hook"} {
		t.Run(mode, func(t *testing.T) {
			conf := map[string]string{
				"berm.enable": "true", "berm.name": "webapp",
				"berm.delivery": mode, "berm.file.pgpass.from": "DB_PASSWORD",
			}
			cfg := &config.Config{Sources: map[string]config.Source{
				"webapp":   {File: "/nonexistent/webapp.sops.env", Format: "dotenv"},
				"postgres": {File: "/nonexistent/postgres.sops.env", Format: "dotenv"},
			}}
			rt := newFakeRuntime()
			app := runtime.Container{ID: cid, Name: "/webapp", Service: "webapp", State: "running", Labels: conf}
			addContainer(rt, app)
			good := newMemOpener()
			good.set("webapp", "h1", map[string]string{"DB_PASSWORD": "v"})
			op := &swapOpener{Opener: &standingFailOpener{hash: "h1"}}
			auth := &stubAuth{id: &peerauth.Identity{ContainerID: cid, ServiceName: "webapp", Labels: conf}}
			hb := filepath.Join(t.TempDir(), "hb", "heartbeat")
			d, sock, _, _ := testDaemon(t, rt, op, cfg, auth, nil, func(d *Daemon) { d.heartbeatPath = hb })
			ctx := context.Background()

			ask := func(with map[string]string) error {
				t.Helper()
				var b *wire.Bundle
				var err error
				if mode == "hook" {
					b, err = dialAndHook(t, d.hookSockPath, cid, with)
				} else {
					auth.id.Labels = with
					b, err = dialAndFetch(t, sock)
				}
				if err == nil {
					b.Destroy()
				}
				return err
			}
			check := func(when, want string) {
				t.Helper()
				if errs, err := ReadDeliveryErrors(hb); err != nil || strings.Join(errs, "\n") != want {
					t.Fatalf("%s: healthz reads %q (err %v), want %q", when, errs, err, want)
				}
			}
			const failed = "container=cid-webapp service=webapp class=decrypt_failed (once this is fixed, start the container again)"

			// Refused, not failed: another service's source, which it may not read.
			refused := map[string]string{}
			for k, v := range conf {
				refused[k] = v
			}
			refused["berm.file.pgpass.from"] = "postgres/DB_PASSWORD"
			if err := ask(refused); err == nil {
				t.Fatal("a source it may not read was served")
			}
			d.reconcilePass(ctx)
			check("after a refused request", "")

			fail := func() {
				t.Helper()
				if err := ask(conf); err == nil {
					t.Fatal("served with a decrypt that fails")
				}
				check("after a failed request", failed)
			}
			fail()
			d.handleEvent(ctx, runtime.Event{Type: runtime.EventStart, ID: cid})
			d.reconcilePass(ctx)
			check("after its own start event and a pass", failed)

			op.Opener = good
			if err := ask(conf); err != nil {
				t.Fatalf("the good request: %v", err)
			}
			waitFor(t, 2*time.Second, func() bool { return len(d.fails.lines()) == 0 }, "the good request did not clear the failure")
			d.reconcilePass(ctx)
			check("after a good request", "")

			op.Opener = &standingFailOpener{hash: "h1"}
			fail()
			d.handleEvent(ctx, runtime.Event{Type: runtime.EventDestroy, ID: cid})
			d.reconcilePass(ctx)
			check("after it was removed", "")

			// Removed while the event stream was down: the listing says so.
			fail()
			rt.Containers = nil
			later := d.now().Add(time.Second)
			d.now = func() time.Time { return later }
			d.reconcilePass(ctx)
			check("after it left the listing", "")
		})
	}
}

// swapOpener lets a test mend and break the sources under a running daemon.
type swapOpener struct{ delivery.Opener }

// TestPlantedManifestDoesNotHoldUpBerm pins that an app whose delivery failed can't
// stop berm for every other app with what it puts in the manifest's place. berm
// reads that file to see whether another container has filled the volume since.
func TestPlantedManifestDoesNotHoldUpBerm(t *testing.T) {
	for name, plant := range map[string]func(path string) error{
		"a pipe":           func(p string) error { return syscall.Mkfifo(p, 0o644) },
		"a link to a pipe": func(p string) error { return errors.Join(syscall.Mkfifo(p+"2", 0o644), os.Symlink("manifest2", p)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFailFixture(t)
			if err := f.d.reconcileVolumes(context.Background()); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(f.mount, "manifest")
			if err := plant(path); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				f.d.reconcilePass(context.Background())
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("berm waits for the app's pipe")
				if w, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					w.Close() // lets the reader go, so the test can end
				}
				<-done
			}
			if len(f.d.fails.lines()) != 1 {
				t.Errorf("standing failures = %q, want the one of webapp", f.d.fails.lines())
			}
		})
	}
}
