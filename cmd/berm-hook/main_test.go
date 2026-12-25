// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tagwright/berm/internal/hook"
	"github.com/tagwright/berm/internal/wire"
)

// TestInjectIgnoresTheStatePID pins that the secret goes under the container's
// root whatever pid the state carries. A createContainer hook gets the pid as the
// container sees it: 0 from crun up to 1.30, 1 from crun 1.31, where 1 in the
// host's /proc is the host's init and never the container.
func TestInjectIgnoresTheStatePID(t *testing.T) {
	for _, pid := range []int{0, 1, os.Getpid()} {
		root, err := os.MkdirTemp("/dev/shm", "berm-inject-")
		if err != nil {
			t.Skipf("needs a writable /dev/shm: %v", err)
		}
		t.Cleanup(func() { os.RemoveAll(root) })
		b := &wire.Bundle{}
		b.Files = []wire.File{{Path: "/run/berm/x", Owner: "0:0", Mode: "0400", Data: b.AddSecret([]byte("s"))}}
		if err := inject(b, hook.State{ID: "c", PID: pid, Root: root}, wire.DefaultManifestPath, true); err != nil {
			t.Errorf("pid %d: %v", pid, err)
		}
		b.Destroy()
		if got, err := os.ReadFile(filepath.Join(root, "run/berm/x")); err != nil || string(got) != "s" {
			t.Errorf("pid %d: under the container's root: %q, %v", pid, got, err)
		}
	}
}
