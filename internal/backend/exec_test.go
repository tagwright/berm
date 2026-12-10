// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package backend

import (
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"
)

// stderrMarker stands in for whatever a failing sops prints on stderr. The
// decrypt error must never carry it: the daemon has no debug log level to keep
// it at, so it is dropped.
const stderrMarker = "SOPS-STDERR-MARKER-91c4"

// failingSops is a command that writes the marker to stderr and exits 3, the
// shape of a sops decrypt failure.
func failingSops() *exec.Cmd {
	return exec.Command("/bin/sh", "-c", "echo "+stderrMarker+" >&2; exit 3")
}

// TestDecryptFailureCarriesNoStderr covers both decrypt paths, the streaming
// one and the capture one. The error must be ErrDecrypt with the exit code, so
// the command is proven to have run and written its stderr, and must not hold
// any of that stderr.
func TestDecryptFailureCarriesNoStderr(t *testing.T) {
	_, streamErr := streamDecrypt(failingSops(), io.Discard)
	_, captureErr := captureDecrypt(failingSops())
	for name, err := range map[string]error{"stream": streamErr, "capture": captureErr} {
		if !errors.Is(err, ErrDecrypt) {
			t.Fatalf("%s: err = %v, want ErrDecrypt", name, err)
		}
		if !strings.Contains(err.Error(), "exit 3") {
			t.Fatalf("%s: err = %q, want the exit code", name, err)
		}
		if strings.Contains(err.Error(), stderrMarker) {
			t.Errorf("%s: decrypt error carries sops stderr: %q", name, err)
		}
	}
}
