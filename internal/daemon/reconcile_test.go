// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tagwright/core/runtime"
	"github.com/tagwright/core/runtime/runtimetest"

	"github.com/tagwright/berm/internal/backend"
	"github.com/tagwright/berm/internal/config"
)

// TestReconcilePopulatesCreatedButNotStartedVolumeContainer pins the integration
// finding that the volume-mode turnkey deploy deadlocked: compose creates the app
// up front and gates its start on a waiter that blocks on the manifest, but the
// daemon populated the volume only on the app's START event, which never fired.
// The reconcile pass must populate a volume-mode container that has been created
// (never started) so the manifest appears and the waiter clears. Found live via
// docker compose in the chunk-9a integration harness.
func TestReconcilePopulatesCreatedButNotStartedVolumeContainer(t *testing.T) {
	const secret = "reconcile-volume-secret-abcdef"
	opener, cfg := realOpener(t,
		sopsSource{
			name:   "webapp",
			format: backend.FormatDotenv,
			dotenv: []kv{{"DB_PASSWORD", secret}},
		},
	)

	rt := newFakeRuntime()
	// A CREATED, never-started volume-mode container: no start event is ever fed
	// to the loop, mirroring the compose app gated behind the manifest waiter.
	addContainer(rt, runtime.Container{
		ID:      "cid-webapp",
		Name:    "/webapp",
		Service: "webapp",
		State:   "created",
		Labels: map[string]string{
			"berm.enable":           "true",
			"berm.delivery":         "volume",
			"berm.file.pgpass.from": "DB_PASSWORD",
		},
	})

	volRoot := tmpfsDir(t)
	// The operator mounts the app's shared volume into the daemon: its daemon-side
	// mount must already exist for the reconcile to write into it. volName is the
	// default berm-<service>.
	mountPath := filepath.Join(volRoot, "berm-webapp")
	if err := os.MkdirAll(mountPath, 0o755); err != nil {
		t.Fatalf("prepare mounted volume dir: %v", err)
	}

	d, err := New(Config{
		Runtime:           rt,
		Berm:              cfg,
		Opener:            opener,
		Sink:              &fakeSink{},
		VolumeMountRoot:   volRoot,
		LedgerPath:        filepath.Join(t.TempDir(), "ledger.json"),
		ReconcileInterval: -1, // drive reconcile manually, no background ticker
		Clock:             func() time.Time { return time.Unix(1735689600, 0).UTC() },
		Logger:            slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Before reconcile: no manifest, so the waiter would block forever.
	manifestPath := filepath.Join(mountPath, "manifest")
	if _, err := os.Stat(manifestPath); err == nil {
		t.Fatal("manifest present before reconcile: test setup is wrong")
	}

	// The reconcile populates the created-but-not-started container.
	d.reconcileVolumes(context.Background())

	filePath := filepath.Join(mountPath, "pgpass")
	data, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("reconcile did not write the secret into the created container's volume: %v", err)
	}
	if string(data) != secret {
		t.Errorf("reconciled volume file = %q, want %q", data, secret)
	}
	if _, err := os.Stat(manifestPath); err != nil {
		t.Errorf("reconcile did not write the manifest (the waiter's ready signal): %v", err)
	}

	// Idempotent: a second reconcile is a no-op because the manifest (ready
	// signal) is now present. It must not error or re-alert.
	sink2 := &fakeSink{}
	d.sink = sink2
	d.reconcileVolumes(context.Background())
	if sink2.count() != 0 {
		t.Errorf("second reconcile alerted %d time(s), want 0 (already populated)", sink2.count())
	}
}

// serveFixture is a daemon over the shared fake runtime and an in-memory opener
// with one healthy volume container, webapp, that the reconcile can serve. It
// decrypts nothing, so it runs without sops or age.
type serveFixture struct {
	d      *Daemon
	rt     *runtimetest.Runtime
	op     *memOpener
	cfg    *config.Config
	logs   *bytes.Buffer
	vols   string
	hbPath string
}

// volumeLabels is a valid volume-mode label set, with extra labels laid over it.
func volumeLabels(extra map[string]string) map[string]string {
	l := map[string]string{
		"berm.enable":           "true",
		"berm.delivery":         "volume",
		"berm.file.pgpass.from": "DB_PASSWORD",
	}
	for k, v := range extra {
		l[k] = v
	}
	return l
}

func newServeFixture(t *testing.T) *serveFixture {
	t.Helper()
	op := newMemOpener()
	op.set("webapp", "hash-1", map[string]string{"DB_PASSWORD": "first-value-abcdef"})
	cfg := &config.Config{Sources: map[string]config.Source{
		"webapp": {File: "/nonexistent/webapp.sops.env", Format: "dotenv"},
	}}
	rt := newFakeRuntime()
	addContainer(rt, runtime.Container{
		ID: "cid-webapp", Name: "/webapp", Service: "webapp", State: "created",
		Labels: volumeLabels(nil),
	})
	f := &serveFixture{rt: rt, op: op, cfg: cfg, logs: &bytes.Buffer{}, vols: tmpfsDir(t)}
	f.hbPath = filepath.Join(t.TempDir(), "hb", "heartbeat")
	f.mountVolume(t, "webapp")
	d, err := New(Config{
		Runtime: rt, Berm: cfg, Opener: op, Sink: &fakeSink{},
		VolumeMountRoot:   f.vols,
		LedgerPath:        filepath.Join(t.TempDir(), "ledger.json"),
		HeartbeatPath:     f.hbPath,
		ReconcileInterval: -1,
		Clock:             func() time.Time { return time.Unix(1735689600, 0).UTC() },
		Logger:            slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	f.d = d
	return f
}

// mountVolume makes the daemon-side mount of a service's volume, as the operator
// does by mounting the shared volume into the daemon.
func (f *serveFixture) mountVolume(t *testing.T, service string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(f.vols, "berm-"+service), 0o755); err != nil {
		t.Fatal(err)
	}
}

// pass runs one reconcile pass and the beat that follows a good one, then reads
// back what `berm healthz` would read: the standing error lines.
func (f *serveFixture) pass(t *testing.T) []string {
	t.Helper()
	f.d.reconcilePass(context.Background())
	errs, err := ReadDeliveryErrors(f.hbPath)
	if err != nil {
		t.Fatalf("ReadDeliveryErrors: %v", err)
	}
	return errs
}

func (f *serveFixture) served(service string) bool {
	_, err := os.Stat(filepath.Join(f.vols, "berm-"+service, "manifest"))
	return err == nil
}

// TestReconcileStandingErrorIsPublishedAndOthersServed pins that a container
// whose label or source cannot resolve is named in the standing errors that
// `berm healthz` lists, with its container, service and class, while the other
// containers are still served, and that the error clears once it is fixed.
func TestReconcileStandingErrorIsPublishedAndOthersServed(t *testing.T) {
	cases := []struct {
		name      string
		labels    map[string]string
		wantClass string
		fix       func(f *serveFixture)
	}{
		{
			name:      "bad label",
			labels:    volumeLabels(map[string]string{"berm.delivery": "bogus"}),
			wantClass: "malformed",
			fix: func(f *serveFixture) {
				f.op.set("broken", "hash-b", map[string]string{"DB_PASSWORD": "second-value-abcdef"})
				f.cfg.Sources["broken"] = config.Source{File: "/nonexistent/broken.sops.env", Format: "dotenv"}
				f.rt.Containers[1].Labels = volumeLabels(nil)
			},
		},
		{
			name:      "unknown source",
			labels:    volumeLabels(nil),
			wantClass: "missing_source",
			fix: func(f *serveFixture) {
				f.op.set("broken", "hash-b", map[string]string{"DB_PASSWORD": "second-value-abcdef"})
				f.cfg.Sources["broken"] = config.Source{File: "/nonexistent/broken.sops.env", Format: "dotenv"}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newServeFixture(t)
			f.mountVolume(t, "broken")
			addContainer(f.rt, runtime.Container{
				ID: "cid-broken", Name: "/broken", Service: "broken", State: "created",
				Labels: tc.labels,
			})

			errs := f.pass(t)
			if len(errs) != 1 {
				t.Fatalf("standing errors = %q, want exactly one", errs)
			}
			for _, want := range []string{"container=cid-broken", "service=broken", "class=" + tc.wantClass} {
				if !strings.Contains(errs[0], want) {
					t.Errorf("standing error %q does not name %q", errs[0], want)
				}
			}
			if !f.served("webapp") {
				t.Error("the healthy container was not served beside the broken one")
			}
			if f.served("broken") {
				t.Error("the broken container was served")
			}

			// The error stands across passes without repeating in the log.
			f.pass(t)
			f.pass(t)
			if got := strings.Count(f.logs.String(), "standing label or source error"); got != 1 {
				t.Errorf("standing error logged %d times over 3 passes, want 1", got)
			}

			// Fixed: the line goes, and the container is served.
			tc.fix(f)
			if errs := f.pass(t); len(errs) != 0 {
				t.Errorf("after the fix standing errors = %q, want none", errs)
			}
			if !f.served("broken") {
				t.Error("the fixed container was not served")
			}
		})
	}
}

// TestReconcileStandingErrorClearsWhenContainerGoes pins that a standing label
// error leaves the report when its container is removed, with no event needed.
func TestReconcileStandingErrorClearsWhenContainerGoes(t *testing.T) {
	f := newServeFixture(t)
	addContainer(f.rt, runtime.Container{
		ID: "cid-broken", Name: "/broken", Service: "broken", State: "created",
		Labels: volumeLabels(map[string]string{"berm.delivery": "bogus"}),
	})
	if errs := f.pass(t); len(errs) != 1 {
		t.Fatalf("standing errors = %q, want one", errs)
	}
	f.rt.Containers = f.rt.Containers[:1]
	if errs := f.pass(t); len(errs) != 0 {
		t.Errorf("after the container went standing errors = %q, want none", errs)
	}
}

// TestReconcileConflictingNameIsStanding pins that a container whose two berm
// name labels disagree, which has no service name to resolve, is still named.
func TestReconcileConflictingNameIsStanding(t *testing.T) {
	f := newServeFixture(t)
	addContainer(f.rt, runtime.Container{
		ID: "cid-twice", Name: "/twice", Service: "twice", State: "created",
		Labels: volumeLabels(map[string]string{"berm.name": "one", "tagwright.secret.name": "two"}),
	})
	errs := f.pass(t)
	if len(errs) != 1 || !strings.Contains(errs[0], "container=cid-twice") || !strings.Contains(errs[0], "class=conflicting_name") {
		t.Fatalf("standing errors = %q, want one naming cid-twice and conflicting_name", errs)
	}
}

// TestReconcileChangedSourceIsNotRewritten pins the rule that berm writes a
// volume only while it has no manifest (there is no live reload): once the
// manifest is there, a source that changed is left alone, and `berm stale`
// reports the difference instead.
func TestReconcileChangedSourceIsNotRewritten(t *testing.T) {
	f := newServeFixture(t)
	f.pass(t)
	if !f.served("webapp") {
		t.Fatal("setup: the first pass did not serve webapp")
	}
	valuePath := filepath.Join(f.vols, "berm-webapp", "pgpass")
	manifestPath := filepath.Join(f.vols, "berm-webapp", "manifest")
	beforeValue, err := os.ReadFile(valuePath)
	if err != nil {
		t.Fatal(err)
	}
	beforeManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}

	f.op.set("webapp", "hash-2", map[string]string{"DB_PASSWORD": "rotated-value-abcdef"})
	f.pass(t)
	f.pass(t)

	afterValue, _ := os.ReadFile(valuePath)
	afterManifest, _ := os.ReadFile(manifestPath)
	if !bytes.Equal(afterValue, beforeValue) {
		t.Errorf("a changed source rewrote the delivered file: %q -> %q", beforeValue, afterValue)
	}
	if !bytes.Equal(afterManifest, beforeManifest) {
		t.Error("a changed source rewrote the manifest")
	}
	drift, err := f.d.Ledger().Drift(f.op)
	if err != nil {
		t.Fatalf("Drift: %v", err)
	}
	if len(drift) != 1 || drift[0].Container != "cid-webapp" || drift[0].Source != "webapp" ||
		drift[0].InjectedHash != "hash-1" || drift[0].CurrentHash != "hash-2" {
		t.Errorf("stale drift = %+v, want one entry for cid-webapp/webapp hash-1 -> hash-2", drift)
	}
}
