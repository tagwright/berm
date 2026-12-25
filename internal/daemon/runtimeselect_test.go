// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/tagwright/berm/internal/config"
)

// TestSocketOrDefaultNeverEmpty pins the integration finding that an unset
// BERM_SOCKET must fall back to the runtime's conventional socket, never an
// empty string. The core adapter builds its host as "unix://" + socket, so an
// empty socket yields the unparseable host "unix://": the daemon then connects
// to nothing, authenticates no caller (every fetch is refused "unauthenticated"),
// and watches no container. Found live in the chunk-9a integration harness,
// where the shipped deploy sets no BERM_SOCKET.
func TestSocketOrDefaultNeverEmpty(t *testing.T) {
	cases := []struct {
		name    string
		runtime string
		socket  string
		want    string
	}{
		{"docker empty -> default", "docker", "", DefaultDockerSocket},
		{"unset runtime empty -> docker default", "", "", DefaultDockerSocket},
		{"podman empty -> podman default", "podman", "", DefaultPodmanSocket},
		{"explicit socket passes through", "docker", "/custom/docker.sock", "/custom/docker.sock"},
		{"explicit podman socket passes through", "podman", "/run/user/1000/podman/podman.sock", "/run/user/1000/podman/podman.sock"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := socketOrDefault(c.runtime, c.socket)
			if got == "" {
				t.Fatalf("socketOrDefault(%q,%q) returned empty: core would build the invalid host \"unix://\"", c.runtime, c.socket)
			}
			if got != c.want {
				t.Fatalf("socketOrDefault(%q,%q) = %q, want %q", c.runtime, c.socket, got, c.want)
			}
		})
	}
}

// TestPodmanFound pins when berm uses Podman without being told to: only Podman's
// socket is there. That covers a Podman compose file that never set BERM_RUNTIME.
// Anything the environment names wins, and so does a Docker socket.
func TestPodmanFound(t *testing.T) {
	dir := t.TempDir()
	socket := func(name string) string {
		p := filepath.Join(dir, name)
		l, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return p
	}
	docker, podman := socket("docker.sock"), socket("podman.sock")
	gone, folder := filepath.Join(dir, "gone.sock"), filepath.Join(dir, "folder.sock")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, docker, podman string
		want                 bool
	}{
		{"only podman", gone, podman, true},
		{"a folder where docker's socket was to be mounted", folder, podman, true},
		{"both", docker, podman, false},
		{"only docker", docker, gone, false},
		{"neither", gone, gone, false},
		{"a folder where podman's socket was to be mounted", gone, folder, false},
	}
	for _, c := range cases {
		if got := onlyPodman(c.docker, c.podman); got != c.want {
			t.Errorf("%s: onlyPodman = %v, want %v", c.name, got, c.want)
		}
	}

	// What the environment names is never second-guessed, whatever is on disk.
	for _, g := range []config.Globals{{Runtime: "docker"}, {Runtime: "podman"}, {Socket: "/custom.sock"}} {
		if PodmanFound(&config.Config{Globals: g}) {
			t.Errorf("PodmanFound with %+v set, want false", g)
		}
	}
}
