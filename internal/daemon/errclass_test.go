// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"context"
	"fmt"
	"strings"
	"syscall"
	"testing"

	"github.com/tagwright/berm/internal/backend"
	"github.com/tagwright/berm/internal/peerauth"
)

// errDetailMarker stands in for detail an unclassified error chain may carry
// past the classified prefix, such as the head of sops stderr. It must not reach
// the daemon log, the alert, or the wire.
const errDetailMarker = "sops-stderr-head-marker-77d1"

// failingOpener opens every source with a decrypt failure whose chain carries
// errDetailMarker, the way a sops failure used to carry its stderr head.
type failingOpener struct{ *recordingOpener }

func (o failingOpener) OpenSource(ctx context.Context, source string) (backend.Opened, error) {
	_, _ = o.recordingOpener.OpenSource(ctx, source)
	return nil, fmt.Errorf("backend: source %q: %w: exit 1: %s", source, backend.ErrDecrypt, errDetailMarker)
}

// TestUnclassifiedFailureLogsClassAndContainerOnly drives a client fetch whose
// decrypt fails. The daemon log names the container and a class, and holds none
// of the error chain's detail. The alert and the wire reason hold none of it
// either.
func TestUnclassifiedFailureLogsClassAndContainerOnly(t *testing.T) {
	inner, cfg := hookTrustFixture()
	auth := &stubAuth{id: &peerauth.Identity{
		ContainerID: "cid-attacker",
		ServiceName: "attacker",
		Labels:      attackerPeer().id.Labels,
	}}
	sink := &fakeSink{}
	_, sock, logBuf, _ := testDaemon(t, newFakeRuntime(), failingOpener{inner}, cfg, auth, sink)

	b, err := dialAndFetch(t, sock)
	if err == nil {
		b.Destroy()
		t.Fatal("a fetch whose decrypt failed returned a bundle")
	}
	if !strings.Contains(err.Error(), "daemon refused: internal error") {
		t.Fatalf("wire reason = %v, want internal error", err)
	}
	if len(inner.openedSources()) == 0 {
		t.Fatal("the fetch never reached the opener, so the failure path was not exercised")
	}

	logs := logBuf.String()
	if strings.Contains(logs, errDetailMarker) {
		t.Errorf("daemon log carries the error chain detail:\n%s", logs)
	}
	if !strings.Contains(logs, `msg="injection failed" container=cid-attacker`) || !strings.Contains(logs, "class=decrypt_failed") {
		t.Errorf("daemon log does not name the container and the class:\n%s", logs)
	}
	if strings.Contains(sink.text(), errDetailMarker) {
		t.Errorf("alert carries the error chain detail: %s", sink.text())
	}
	alerts := sink.all()
	if len(alerts) != 1 || alerts[0].Fields["class"] != "decrypt_failed" || alerts[0].Fields["container"] != "cid-attacker" {
		t.Errorf("want one alert naming the container and class decrypt_failed, got %+v", alerts)
	}
}

// TestFailureClassNamesEachSentinel pins the class table: each sentinel maps to
// its token through any amount of wrapping, an error that wraps none is
// internal, and the first match wins when a chain wraps two.
func TestFailureClassNamesEachSentinel(t *testing.T) {
	for _, fc := range failureClasses {
		wrapped := fmt.Errorf("outer: %w", fmt.Errorf("middle %q: %w", "detail", fc.err))
		if got := failureClass(wrapped); got != fc.class {
			t.Errorf("failureClass(wrapped %v) = %q, want %q", fc.err, got, fc.class)
		}
	}
	if got := failureClass(fmt.Errorf("something else: %s", errDetailMarker)); got != "internal" {
		t.Errorf("failureClass(no sentinel) = %q, want internal", got)
	}
	// The class is all berm logs of a refused write, so a kernel without openat2 has
	// to be told from the rest.
	if got := failureClass(fmt.Errorf("resolve: %w", syscall.ENOSYS)); got != "kernel_too_old" {
		t.Errorf("failureClass(ENOSYS) = %q, want kernel_too_old", got)
	}
	both := fmt.Errorf("%w and %w", backend.ErrDecrypt, backend.ErrNoSuchKey)
	if got := failureClass(both); got != "decrypt_failed" {
		t.Errorf("failureClass(decrypt and no-such-key) = %q, want decrypt_failed", got)
	}
	seen := map[string]bool{}
	for _, fc := range failureClasses {
		if seen[fc.class] {
			t.Errorf("class %q is used twice", fc.class)
		}
		seen[fc.class] = true
	}
}
