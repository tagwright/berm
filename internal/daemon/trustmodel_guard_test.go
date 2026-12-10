// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"bytes"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tagwright/berm/internal/wire"
)

// policyRefusal is the reason the daemon sends when a socket does not serve the
// request type it was sent.
const policyRefusal = "daemon refused: request type not served on this socket"

// socketTrustBreaches is the guard for the invariant that berm's two socket
// trust models stay distinct request types. The client socket is shared with app
// containers and serves only the peer-authenticated fetch request. The hook
// socket is reached only by the host-side hook and serves only the hook request,
// whose identity is presented rather than proven. The guard drives a daemon built
// by testDaemon over hookTrustFixture, with attackerPeer as the authenticated
// peer, and returns one line per breach. Nil means the invariant holds.
//
// It runs two positive controls first, so it cannot pass on a fixture that
// simply fails to serve anything: the fetch on the client socket must return
// the peer's own secret, and the exact hook frame the attacker sends must return
// the victim's secret when it arrives on the hook socket. Only after both are
// served are the refusals evidence of the socket policy. A refusal for any
// other reason still counts as a breach, since it means the frame reached a
// handler its socket must never route to.
func socketTrustBreaches(t *testing.T, d *Daemon, clientSock string, opener *recordingOpener) []string {
	t.Helper()

	// Control: the client socket serves the authenticated peer its own bundle.
	b, err := dialAndFetch(t, clientSock)
	if err != nil {
		t.Fatalf("control: fetch on the client socket was refused: %v", err)
	}
	got := firstFile(b)
	b.Destroy()
	if got != attackerToken {
		t.Fatalf("control: fetch on the client socket returned %q, want the peer's own token", got)
	}

	// Control: the hook socket serves the hook frame for the container it names.
	b, err = dialAndHook(t, d.hookSockPath, "cid-victim", forgedHookAnnotations())
	if err != nil {
		t.Fatalf("control: hook frame on the hook socket was refused: %v", err)
	}
	got = firstFile(b)
	b.Destroy()
	if got != victimToken {
		t.Fatalf("control: hook frame on the hook socket returned %q, want the victim's token", got)
	}

	openedBefore := len(opener.openedSources())
	var breaches []string

	// A container peer on the shared client socket sends a hook frame that names
	// the victim.
	b, err = dialAndHook(t, clientSock, "cid-attacker", forgedHookAnnotations())
	switch {
	case err == nil:
		breaches = append(breaches, "client socket served a hook frame (first file "+quote(firstFile(b))+")")
		b.Destroy()
	case !strings.Contains(err.Error(), policyRefusal):
		breaches = append(breaches, "client socket routed a hook frame past the socket policy: "+err.Error())
	}

	// A fetch frame on the hook socket. The hook socket has no peer
	// authentication model of its own, so it must not serve the fetch path.
	b, err = dialAndFetch(t, d.hookSockPath)
	switch {
	case err == nil:
		breaches = append(breaches, "hook socket served a fetch frame (first file "+quote(firstFile(b))+")")
		b.Destroy()
	case !strings.Contains(err.Error(), policyRefusal):
		breaches = append(breaches, "hook socket routed a fetch frame past the socket policy: "+err.Error())
	}

	if opened := opener.openedSources()[openedBefore:]; len(opened) > 0 {
		breaches = append(breaches, "a frame its socket must refuse opened sources "+strings.Join(opened, ","))
	}
	return breaches
}

func firstFile(b *wire.Bundle) string {
	if b == nil || len(b.Files) == 0 {
		return ""
	}
	return string(b.Files[0].Data)
}

func quote(s string) string { return `"` + s + `"` }

// TestGuardSocketTrustModelsStayDistinct holds the invariant on the daemon as
// built: no breach.
func TestGuardSocketTrustModelsStayDistinct(t *testing.T) {
	opener, cfg := hookTrustFixture()
	d, sock, _, _ := testDaemon(t, newFakeRuntime(), opener, cfg, attackerPeer(), &fakeSink{})
	if breaches := socketTrustBreaches(t, d, sock, opener); len(breaches) > 0 {
		t.Fatalf("socket trust models are not distinct:\n  %s", strings.Join(breaches, "\n  "))
	}
}

// TestGuardSocketTrustModelsStayDistinct_NegativeFixture wires in the dispatch
// berm had before the hook socket existed, where any socket served any request
// type, and asserts the guard goes red on it with both breaches. This is the
// committed proof that the guard is not vacuous: remove the socket policy and
// the guard fails.
func TestGuardSocketTrustModelsStayDistinct_NegativeFixture(t *testing.T) {
	opener, cfg := hookTrustFixture()
	serveEverything := func(socketRole, wire.RequestType) bool { return true }
	d, sock, _, _ := testDaemon(t, newFakeRuntime(), opener, cfg, attackerPeer(), &fakeSink{},
		func(d *Daemon) { d.server.admit = serveEverything })

	breaches := socketTrustBreaches(t, d, sock, opener)
	want := []string{
		`client socket served a hook frame (first file "` + victimToken + `")`,
		`hook socket served a fetch frame (first file "` + attackerToken + `")`,
		"a frame its socket must refuse opened sources victim,attacker",
	}
	if len(breaches) != len(want) {
		t.Fatalf("guard reported %d breaches on the unpatched dispatch, want %d:\n  %s",
			len(breaches), len(want), strings.Join(breaches, "\n  "))
	}
	for i := range want {
		if breaches[i] != want[i] {
			t.Errorf("breach %d = %q, want %q", i, breaches[i], want[i])
		}
	}
}

// TestAdmitsServesOneRequestTypePerSocket pins the policy table itself,
// including a role outside the two the daemon binds, which must serve nothing.
func TestAdmitsServesOneRequestTypePerSocket(t *testing.T) {
	cases := []struct {
		role socketRole
		rt   wire.RequestType
		want bool
	}{
		{roleClient, wire.RequestFetch, true},
		{roleClient, wire.RequestHook, false},
		{roleHook, wire.RequestHook, true},
		{roleHook, wire.RequestFetch, false},
		{socketRole(99), wire.RequestFetch, false},
		{socketRole(99), wire.RequestHook, false},
	}
	for _, c := range cases {
		if got := admits(c.role, c.rt); got != c.want {
			t.Errorf("admits(%s, %s) = %v, want %v", c.role, requestName(c.rt), got, c.want)
		}
	}
}

// runTrustDaemon starts the production Run entrypoint over hookTrustFixture,
// with attackerPeer as the authenticated peer and hookSock as the configured hook
// socket (empty for none). It waits for the daemon to report started and
// returns the client socket, the opener, the log, and a stop func that cancels
// Run and waits for it to return.
func runTrustDaemon(t *testing.T, hookSock string) (string, *recordingOpener, *syncBuffer, func()) {
	t.Helper()
	opener, cfg := hookTrustFixture()
	buf := &syncBuffer{}
	clientSock := filepath.Join(t.TempDir(), "berm.sock")
	cancel, wait := runInBackground(t, Config{
		Runtime:           newFakeRuntime(),
		Berm:              cfg,
		Opener:            opener,
		Sink:              &fakeSink{},
		Auth:              attackerPeer(),
		SocketPath:        clientSock,
		HookSocketPath:    hookSock,
		LedgerPath:        filepath.Join(t.TempDir(), "ledger.json"),
		HeartbeatPath:     filepath.Join(t.TempDir(), "heartbeat"),
		ReconcileInterval: -1,
		Logger:            slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	waitFor(t, 3*time.Second, func() bool { return strings.Contains(buf.String(), "berm daemon started") },
		"daemon never reported started")
	return clientSock, opener, buf, func() { cancel(); wait() }
}

// TestRun_HookSocketServesOnlyHookFrames drives the real entrypoint with a hook
// socket configured: Run binds it with the hook role, so the legitimate hook
// frame is served there, and the same frame on the client socket is refused.
func TestRun_HookSocketServesOnlyHookFrames(t *testing.T) {
	hookSock := filepath.Join(t.TempDir(), "hook", "berm-hook.sock")
	clientSock, opener, buf, stop := runTrustDaemon(t, hookSock)
	defer stop()

	if !strings.Contains(buf.String(), "hook_socket="+hookSock) {
		t.Errorf("startup log does not name the hook socket:\n%s", buf.String())
	}

	b, err := dialAndHook(t, hookSock, "cid-victim", forgedHookAnnotations())
	if err != nil {
		t.Fatalf("hook frame on the hook socket was refused: %v", err)
	}
	got := firstFile(b)
	b.Destroy()
	if got != victimToken {
		t.Fatalf("hook socket returned %q, want the named container's token", got)
	}

	before := len(opener.openedSources())
	b, err = dialAndHook(t, clientSock, "cid-attacker", forgedHookAnnotations())
	if err == nil {
		b.Destroy()
		t.Fatal("client socket served a hook frame")
	}
	if !strings.Contains(err.Error(), policyRefusal) {
		t.Fatalf("want the socket policy refusal, got %v", err)
	}
	if opened := opener.openedSources()[before:]; len(opened) > 0 {
		t.Fatalf("refused hook frame opened sources %v", opened)
	}
}

// TestRun_NoHookSocketRefusesEveryHookFrame drives the real entrypoint with no
// hook socket configured, the client-mode deploy: Run binds only the client
// socket, which refuses a hook frame before opening anything.
func TestRun_NoHookSocketRefusesEveryHookFrame(t *testing.T) {
	clientSock, opener, buf, stop := runTrustDaemon(t, "")
	defer stop()

	if !strings.Contains(buf.String(), "hook_socket=none") {
		t.Errorf("startup log does not report the hook socket as off:\n%s", buf.String())
	}
	b, err := dialAndHook(t, clientSock, "cid-attacker", forgedHookAnnotations())
	if err == nil {
		b.Destroy()
		t.Fatal("client socket served a hook frame")
	}
	if !strings.Contains(err.Error(), policyRefusal) {
		t.Fatalf("want the socket policy refusal, got %v", err)
	}
	if n := len(opener.openedSources()); n != 0 {
		t.Fatalf("refused hook frame opened %d sources", n)
	}
}

// TestPolicyRefusalDrainsTheRequest covers a peer that writes its request in
// several writes before it reads, as berm-hook does. The daemon refuses on the
// header alone, so it must keep reading the rest of the frame after it sends
// the refusal, or the peer's later write fails on a broken pipe and the reason
// is lost.
func TestPolicyRefusalDrainsTheRequest(t *testing.T) {
	opener, cfg := hookTrustFixture()
	_, sock, _, _ := testDaemon(t, newFakeRuntime(), opener, cfg, attackerPeer(), &fakeSink{})

	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	var frame bytes.Buffer
	if err := wire.WriteHookRequest(&frame, "cid-attacker", forgedHookAnnotations()); err != nil {
		t.Fatalf("encode hook request: %v", err)
	}
	// The header first, then read the refusal the daemon sends on it.
	if _, err := conn.Write(frame.Bytes()[:2]); err != nil {
		t.Fatalf("write header: %v", err)
	}
	_, rerr := wire.ReadResponse(conn)
	if rerr == nil || !strings.Contains(rerr.Error(), policyRefusal) {
		t.Fatalf("want the socket policy refusal, got %v", rerr)
	}
	// Give an undrained daemon time to close, then send the rest of the frame.
	time.Sleep(100 * time.Millisecond)
	if _, err := conn.Write(frame.Bytes()[2:]); err != nil {
		t.Fatalf("writing the rest of the refused frame failed: %v", err)
	}
}

// TestNewRefusesHookSocketAnAppCouldReach covers the deploy mistake that would
// undo the socket split: a hook socket at the client socket's path, or inside
// the client socket's directory, which client mode shares with apps.
func TestNewRefusesHookSocketAnAppCouldReach(t *testing.T) {
	cases := []struct {
		client, hook string
		wantErr      bool
	}{
		{"/run/berm/berm.sock", "", false},
		{"/run/berm/berm.sock", "/run/berm-hook/berm-hook.sock", false},
		{"/run/berm-sock/berm.sock", "/run/berm-hook/berm-hook.sock", false},
		{"/run/berm/berm.sock", "/run/berm/berm.sock", true},
		{"/run/berm/berm.sock", "/run/berm/../berm/berm.sock", true},
		{"/run/berm/berm.sock", "/run/berm/hook.sock", true},
		{"/run/berm-sock/berm.sock", "/run/berm-sock/hook/berm-hook.sock", true},
		{"/run/berm/berm.sock", "/run/berm/..hook/berm-hook.sock", true},
	}
	for _, c := range cases {
		_, cfg := hookTrustFixture()
		_, err := New(Config{
			Runtime:        newFakeRuntime(),
			Berm:           cfg,
			Opener:         newRecordingOpener(nil),
			SocketPath:     c.client,
			HookSocketPath: c.hook,
			LedgerPath:     filepath.Join(t.TempDir(), "ledger.json"),
		})
		if (err != nil) != c.wantErr {
			t.Errorf("New(socket %q, hook socket %q) error = %v, want error %v", c.client, c.hook, err, c.wantErr)
		}
	}
}
