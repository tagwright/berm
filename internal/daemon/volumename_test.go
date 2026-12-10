// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tagwright/core/runtime"

	"github.com/tagwright/berm/internal/backend"
	"github.com/tagwright/berm/internal/config"
)

// TestVolumeDeliveryNeverLeavesTheVolumeRoot starts a volume-mode container
// whose volume name points outside the daemon's volume mount root, either
// through berm.volume or through a berm.name that feeds the default
// berm-<service> name. The daemon must refuse it as a malformed label, open no
// source, and write nothing outside the root, even where the target directory
// exists on tmpfs.
func TestVolumeDeliveryNeverLeavesTheVolumeRoot(t *testing.T) {
	cases := []struct {
		name   string
		labels map[string]string
	}{
		{"berm.volume", map[string]string{
			"berm.enable":        "true",
			"berm.delivery":      "volume",
			"berm.volume":        "../escape",
			"berm.file.tok.from": "TOKEN",
		}},
		{"tagwright.secret.volume", map[string]string{
			"berm.enable":             "true",
			"berm.delivery":           "volume",
			"tagwright.secret.volume": "../escape",
			"berm.file.tok.from":      "TOKEN",
		}},
		{"berm.name", map[string]string{
			"berm.enable":        "true",
			"berm.name":          "x/../../escape",
			"berm.delivery":      "volume",
			"berm.file.tok.from": "TOKEN",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base := tmpfsDir(t)
			root := filepath.Join(base, "volumes")
			escape := filepath.Join(base, "escape")
			for _, dir := range []string{root, escape} {
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}

			opener := newRecordingOpener(map[string]map[string]string{
				"app":            {"TOKEN": "volume-token-3b9d"},
				"x/../../escape": {"TOKEN": "volume-token-3b9d"},
			})
			cfg := &config.Config{Sources: map[string]config.Source{
				"app":            {File: "app.env", Format: string(backend.FormatDotenv)},
				"x/../../escape": {File: "x.env", Format: string(backend.FormatDotenv)},
			}}
			rt := newFakeRuntime()
			addContainer(rt, runtime.Container{ID: "cid-vol", Name: "app", Labels: c.labels})
			sink := &fakeSink{}
			d, err := New(Config{
				Runtime:           rt,
				Berm:              cfg,
				Opener:            opener,
				Sink:              sink,
				LedgerPath:        filepath.Join(t.TempDir(), "ledger.json"),
				VolumeMountRoot:   root,
				ReconcileInterval: -1,
				Clock:             func() time.Time { return time.Unix(1735689600, 0).UTC() },
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			d.handleStart(context.Background(), "cid-vol")

			for _, dir := range []string{escape, root} {
				ents, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				if len(ents) > 0 {
					t.Fatalf("volume delivery wrote %d entries into %s", len(ents), dir)
				}
			}
			if opened := opener.openedSources(); len(opened) > 0 {
				t.Fatalf("refused volume delivery opened sources %v", opened)
			}
			alerts := sink.all()
			if len(alerts) != 1 || alerts[0].Fields["class"] != "malformed" {
				t.Fatalf("want one malformed alert, got %+v", alerts)
			}
		})
	}
}

// TestReconcileSkipsVolumeNameOutsideTheVolumeRoot covers the reconcile pass,
// which populates created-but-not-started volume containers: a name that leaves
// the root is skipped there too, with nothing written.
func TestReconcileSkipsVolumeNameOutsideTheVolumeRoot(t *testing.T) {
	base := tmpfsDir(t)
	root := filepath.Join(base, "volumes")
	escape := filepath.Join(base, "escape")
	for _, dir := range []string{root, escape} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	opener := newRecordingOpener(map[string]map[string]string{"x/../../escape": {"TOKEN": "volume-token-3b9d"}})
	cfg := &config.Config{Sources: map[string]config.Source{
		"x/../../escape": {File: "x.env", Format: string(backend.FormatDotenv)},
	}}
	rt := newFakeRuntime()
	addContainer(rt, runtime.Container{ID: "cid-vol", Name: "app", Labels: map[string]string{
		"berm.enable":        "true",
		"berm.name":          "x/../../escape",
		"berm.delivery":      "volume",
		"berm.file.tok.from": "TOKEN",
	}})
	d, err := New(Config{
		Runtime:           rt,
		Berm:              cfg,
		Opener:            opener,
		Sink:              &fakeSink{},
		LedgerPath:        filepath.Join(t.TempDir(), "ledger.json"),
		VolumeMountRoot:   root,
		ReconcileInterval: -1,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	d.reconcileVolumes(context.Background())

	ents, err := os.ReadDir(escape)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) > 0 {
		t.Fatalf("reconcile wrote %d entries outside the volume root", len(ents))
	}
	if opened := opener.openedSources(); len(opened) > 0 {
		t.Fatalf("reconcile opened sources %v for a name outside the root", opened)
	}
}
