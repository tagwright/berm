// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tagwright/core/runtime"
	"github.com/tagwright/core/runtime/runtimetest"

	"github.com/tagwright/berm/internal/backend"
	"github.com/tagwright/berm/internal/config"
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
