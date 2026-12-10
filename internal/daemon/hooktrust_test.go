// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/tagwright/berm/internal/backend"
	"github.com/tagwright/berm/internal/config"
	"github.com/tagwright/berm/internal/delivery"
	"github.com/tagwright/berm/internal/peerauth"
)

// recordingOpener is an in-memory delivery.Opener over dotenv sources that
// records every source it is asked to open. The hook trust tests use it instead
// of the real sops/age opener so they run on any machine, and so a test can
// assert that a refused request never reached a decrypt at all.
type recordingOpener struct {
	mu      sync.Mutex
	sources map[string]map[string][]byte
	opened  []string
}

func newRecordingOpener(sources map[string]map[string]string) *recordingOpener {
	o := &recordingOpener{sources: map[string]map[string][]byte{}}
	for name, kvs := range sources {
		vals := map[string][]byte{}
		for k, v := range kvs {
			vals[k] = []byte(v)
		}
		o.sources[name] = vals
	}
	return o
}

func (o *recordingOpener) OpenSource(_ context.Context, source string) (backend.Opened, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.opened = append(o.opened, source)
	vals, ok := o.sources[source]
	if !ok {
		return nil, fmt.Errorf("recording opener: no such source %q", source)
	}
	return &recordingOpened{vals: vals}, nil
}

func (o *recordingOpener) SourceCipherHash(source string) (string, error) {
	if _, ok := o.sources[source]; !ok {
		return "", fmt.Errorf("recording opener: no such source %q", source)
	}
	return "sha256:" + strings.Repeat("0", 64), nil
}

// openedSources returns every source opened so far.
func (o *recordingOpener) openedSources() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.opened...)
}

var _ delivery.Opener = (*recordingOpener)(nil)

// recordingOpened is a dotenv handle over one recordingOpener source.
type recordingOpened struct {
	vals map[string][]byte
}

func (h *recordingOpened) Format() backend.SourceFormat { return backend.FormatDotenv }

func (h *recordingOpened) Keys() ([]string, error) {
	keys := make([]string, 0, len(h.vals))
	for k := range h.vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

func (h *recordingOpened) Value(key string) ([]byte, error) {
	v, ok := h.vals[key]
	if !ok {
		return nil, backend.ErrNoSuchKey
	}
	return append([]byte(nil), v...), nil
}

func (h *recordingOpened) WriteValue(dst io.Writer, key string) (int64, error) {
	v, ok := h.vals[key]
	if !ok {
		return 0, backend.ErrNoSuchKey
	}
	n, err := dst.Write(v)
	return int64(n), err
}

func (h *recordingOpened) Payload() ([]byte, error) { return nil, backend.ErrWrongFormat }

func (h *recordingOpened) WritePayload(io.Writer) (int64, error) { return 0, backend.ErrWrongFormat }

func (h *recordingOpened) Close() error { return nil }

var _ backend.Opened = (*recordingOpened)(nil)

// Fixture values for the hook trust tests. The victim's token is the secret an
// attacker on the shared client socket tries to obtain.
const (
	victimToken   = "victim-hook-token-7f3a9c"
	attackerToken = "attacker-own-token-51e2"
)

// hookTrustFixture is a berm.yml with two services, each owning its own source,
// and an opener over their plaintext.
func hookTrustFixture() (*recordingOpener, *config.Config) {
	opener := newRecordingOpener(map[string]map[string]string{
		"victim":   {"TOKEN": victimToken},
		"attacker": {"TOKEN": attackerToken},
	})
	cfg := &config.Config{
		Sources: map[string]config.Source{
			"victim":   {File: "victim.env", Format: string(backend.FormatDotenv)},
			"attacker": {File: "attacker.env", Format: string(backend.FormatDotenv)},
		},
	}
	return opener, cfg
}

// attackerPeer is what peer authentication resolves for an ordinary app
// container on the shared client socket: its own id and its own client-mode
// labels, nothing that names the victim.
func attackerPeer() *stubAuth {
	return &stubAuth{id: &peerauth.Identity{
		ContainerID: "cid-attacker",
		ServiceName: "attacker",
		Labels: map[string]string{
			"berm.enable":        "true",
			"berm.delivery":      "client",
			"berm.file.tok.from": "TOKEN",
		},
	}}
}

// forgedHookAnnotations is the hook frame body an attacker sends: it claims the
// victim's identity and hook delivery, which the hook path would otherwise take
// at face value.
func forgedHookAnnotations() map[string]string {
	return map[string]string{
		"berm.enable":        "true",
		"berm.name":          "victim",
		"berm.delivery":      "hook",
		"berm.file.tok.from": "TOKEN",
	}
}

// TestHookFrameFromContainerPeerOnClientSocketRefused is the bypass: an app
// container on the shared client socket sends a hook frame that names another
// service. The daemon must refuse it without opening the victim's source, and
// must record no injection.
func TestHookFrameFromContainerPeerOnClientSocketRefused(t *testing.T) {
	opener, cfg := hookTrustFixture()
	d, sock, logBuf, _ := testDaemon(t, newFakeRuntime(), opener, cfg, attackerPeer(), &fakeSink{})

	bundle, err := dialAndHook(t, sock, "cid-attacker", forgedHookAnnotations())
	if err == nil {
		got := ""
		if len(bundle.Files) > 0 {
			got = string(bundle.Files[0].Data)
		}
		bundle.Destroy()
		t.Fatalf("a hook frame from a container peer on the client socket was served (first file %q)", got)
	}
	if !strings.Contains(err.Error(), "daemon refused") {
		t.Fatalf("want an explicit refusal from the daemon, got %v", err)
	}
	for _, s := range opener.openedSources() {
		if s == "victim" {
			t.Fatal("the refused hook frame still opened the victim's source")
		}
	}
	if _, ok := d.ledger.Record("cid-attacker"); ok {
		t.Fatal("the refused hook frame recorded an injection")
	}
	assertNoValue(t, "daemon log", logBuf.String(), victimToken)
}
