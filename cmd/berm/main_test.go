// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStartupErrorsReachStderr pins that a startup failure is printed, not
// swallowed: the root command silences cobra's error output, and a restart loop
// with an empty log gives the operator nothing to read.
func TestStartupErrorsReachStderr(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.yml")
	if err := os.WriteFile(bad, []byte("sources: [this is not a map\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"daemon, missing config": {"daemon", "--config", "/nonexistent/berm.yml"},
		"validate, bad config":   {"validate", "--config", bad},
		"validate, missing file": {"validate", "--config", "/nonexistent/berm.yml"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var stderr bytes.Buffer
			if code := run(args, &stderr); code != 1 {
				t.Fatalf("exit code = %d, want 1", code)
			}
			if strings.TrimSpace(stderr.String()) == "" {
				t.Fatal("stderr is empty: the startup error was swallowed")
			}
		})
	}
}
