// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tagwright/core/runtime"
	"golang.org/x/sys/unix"

	"github.com/tagwright/berm/internal/backend"
	"github.com/tagwright/berm/internal/config"
	"github.com/tagwright/berm/internal/delivery"
	"github.com/tagwright/berm/internal/peerauth"
	"github.com/tagwright/berm/internal/wire"
)

// syncBuffer is a concurrency-safe buffer for capturing the daemon log across
// the server's goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// testDaemon builds a daemon wired with the given runtime, opener, config,
// authenticator, and sink, listening on a temp client socket and a separate temp
// hook socket (d.hookSockPath), with a captured log. It returns the daemon, the
// client socket path, the log buffer, and starts serving until the returned
// cancel is called. Each opt runs on the built daemon before it starts serving.
func testDaemon(t *testing.T, rt runtime.Runtime, opener delivery.Opener, cfg *config.Config, auth Authenticator, sink Sink, opts ...func(*Daemon)) (*Daemon, string, *syncBuffer, context.CancelFunc) {
	t.Helper()
	logBuf := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	sock := filepath.Join(t.TempDir(), "berm.sock")
	hookSock := filepath.Join(t.TempDir(), "berm-hook.sock")
	d, err := New(Config{
		Runtime:        rt,
		Berm:           cfg,
		Opener:         opener,
		Sink:           sink,
		Auth:           auth,
		SocketPath:     sock,
		HookSocketPath: hookSock,
		LedgerPath:     filepath.Join(t.TempDir(), "ledger.json"),
		Clock:          func() time.Time { return time.Unix(1735689600, 0).UTC() },
		Logger:         log,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, opt := range opts {
		opt(d)
	}
	if err := d.server.listen(sock, roleClient); err != nil {
		t.Fatalf("listen: %v", err)
	}
	if err := d.server.listen(hookSock, roleHook); err != nil {
		t.Fatalf("listen hook socket: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go d.server.serve(ctx)
	t.Cleanup(func() {
		cancel()
		d.server.close()
	})
	return d, sock, logBuf, cancel
}

// dialAndFetch connects to the socket, sends a fetch request, and returns the
// response bundle or the daemon's refusal error.
func dialAndFetch(t *testing.T, sock string) (*wire.Bundle, error) {
	t.Helper()
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if err := wire.WriteRequest(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}
	return wire.ReadResponse(conn)
}

// dialAndHook connects to sock and sends a hook request for containerID with the
// container's presented OCI annotations (its berm.* config), the way the trusted
// pre-start hook does. The daemon serves it only on its hook socket.
func dialAndHook(t *testing.T, sock, containerID string, annotations map[string]string) (*wire.Bundle, error) {
	t.Helper()
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if err := wire.WriteHookRequest(conn, containerID, annotations); err != nil {
		t.Fatalf("write hook request: %v", err)
	}
	return wire.ReadResponse(conn)
}

func TestServerFetchDispatch(t *testing.T) {
	const (
		dbPass   = "p=ss w0rd!"
		apiToken = "tok-abcdef0123456789"
		otherVal = "other-service-only-secret"
	)
	opener, cfg := realOpener(t,
		sopsSource{
			name:   "webapp",
			format: backend.FormatDotenv,
			dotenv: []kv{{"DB_PASSWORD", dbPass}, {"API_TOKEN", apiToken}},
		},
		// A source webapp does not reference and may not read, to prove scoping.
		sopsSource{
			name:   "other-db",
			owner:  "postgres",
			format: backend.FormatDotenv,
			dotenv: []kv{{"SECRET", otherVal}},
		},
	)

	labels := map[string]string{
		"berm.enable":           "true",
		"berm.delivery":         "client",
		"berm.file.pgpass.from": "DB_PASSWORD",
		"berm.env.API_TOKEN":    "API_TOKEN",
		"berm.env.acknowledge":  "true",
	}
	auth := &stubAuth{id: &peerauth.Identity{
		ContainerID: "cid-webapp",
		ServiceName: "webapp",
		Labels:      labels,
	}}

	d, sock, logBuf, _ := testDaemon(t, newFakeRuntime(), opener, cfg, auth, &fakeSink{})

	bundle, err := dialAndFetch(t, sock)
	if err != nil {
		t.Fatalf("fetch refused: %v", err)
	}
	defer bundle.Destroy()

	// File is byte-correct and at the declared path.
	if len(bundle.Files) != 1 {
		t.Fatalf("want 1 file, got %d", len(bundle.Files))
	}
	f := bundle.Files[0]
	if f.Path != "/run/berm/pgpass" {
		t.Errorf("file path = %q, want /run/berm/pgpass", f.Path)
	}
	if string(f.Data) != dbPass {
		t.Errorf("file data = %q, want %q", f.Data, dbPass)
	}
	// Env is byte-correct.
	if len(bundle.Env) != 1 || bundle.Env[0].Name != "API_TOKEN" {
		t.Fatalf("want 1 env API_TOKEN, got %+v", bundle.Env)
	}
	if string(bundle.Env[0].Value) != apiToken {
		t.Errorf("env value = %q, want %q", bundle.Env[0].Value, apiToken)
	}
	// The _FILE pointer is auto-set and non-secret.
	if len(bundle.Pointers) != 1 || bundle.Pointers[0].Name != "DB_PASSWORD_FILE" || bundle.Pointers[0].Path != "/run/berm/pgpass" {
		t.Errorf("pointer = %+v, want DB_PASSWORD_FILE -> /run/berm/pgpass", bundle.Pointers)
	}
	// Scoped to the caller: another service's secret is absent from the manifest
	// and the logs.
	if bytes.Contains(bundle.Manifest, []byte("other-db")) {
		t.Error("bundle manifest names a source the caller did not declare")
	}
	assertNoValue(t, "daemon log", logBuf.String(), otherVal)
	if s := string(bundle.Manifest); len(s) == 0 {
		t.Error("bundle carries no manifest")
	}

	// The injection was recorded in the ledger (recorded asynchronously in the
	// handler goroutine right after the bundle is serialized, so poll for it).
	waitFor(t, time.Second, func() bool {
		_, ok := d.ledger.Record("cid-webapp")
		return ok
	}, "ledger did not record the fetch injection")
	rec, _ := d.ledger.Record("cid-webapp")
	if rec.Service != "webapp" {
		t.Errorf("ledger record service = %q, want webapp", rec.Service)
	}
	if _, ok := rec.Sources["webapp"]; !ok {
		t.Errorf("ledger record missing the webapp source hash: %+v", rec.Sources)
	}
}

// waitFor polls cond until it is true or the timeout elapses.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal(msg)
}

func TestServerHookDispatch(t *testing.T) {
	const tlsKey = "-----BEGIN KEY-----\nabc123def456\n-----END KEY-----\n"
	opener, cfg := realOpener(t,
		sopsSource{
			name:   "hookapp",
			format: backend.FormatDotenv,
			dotenv: []kv{{"TOKEN", "hook-token-value-9876"}},
		},
	)

	// The hook path does NOT inspect the container over the runtime (that would
	// deadlock against the create the pre-start hook blocks): the daemon resolves
	// from the annotations the hook presents. The fake runtime is present only to
	// build the daemon; its Inspect is not consulted on this path.
	rt := newFakeRuntime()
	_ = tlsKey

	d, _, _, _ := testDaemon(t, rt, opener, cfg, &stubAuth{}, &fakeSink{})

	// berm.name identifies the container: the hook has no container name to fall
	// back on, so hook-mode config is presented as annotations including berm.name.
	ann := map[string]string{
		"berm.enable":        "true",
		"berm.name":          "hookapp",
		"berm.delivery":      "hook",
		"berm.file.tok.from": "TOKEN",
	}
	bundle, err := dialAndHook(t, d.hookSockPath, "cid-hookapp", ann)
	if err != nil {
		t.Fatalf("hook refused: %v", err)
	}
	defer bundle.Destroy()

	if len(bundle.Files) != 1 {
		t.Fatalf("want 1 file, got %d", len(bundle.Files))
	}
	if bundle.Files[0].Path != "/run/berm/tok" {
		t.Errorf("file path = %q, want /run/berm/tok", bundle.Files[0].Path)
	}
	if string(bundle.Files[0].Data) != "hook-token-value-9876" {
		t.Errorf("file data = %q, want the token", bundle.Files[0].Data)
	}
	// Hook mode is files only: no env.
	if len(bundle.Env) != 0 {
		t.Errorf("hook bundle carried env: %+v", bundle.Env)
	}
}

func TestServerValidationErrorAlertsNoValue(t *testing.T) {
	const ungrantedVal = "supersecret-ungranted-value-42"
	opener, cfg := realOpener(t,
		sopsSource{
			name:   "webapp",
			format: backend.FormatDotenv,
			dotenv: []kv{{"DB_PASSWORD", "webapp-own-secret-1234"}},
		},
		// Owned by postgres, no grant to webapp: an ungranted (sticky) reference.
		sopsSource{
			name:   "other-db",
			owner:  "postgres",
			format: backend.FormatDotenv,
			dotenv: []kv{{"SECRET", ungrantedVal}},
		},
	)

	labels := map[string]string{
		"berm.enable":      "true",
		"berm.delivery":    "client",
		"berm.file.x.from": "other-db/SECRET", // ungranted cross-service ref
	}
	auth := &stubAuth{id: &peerauth.Identity{
		ContainerID: "cid-webapp",
		ServiceName: "webapp",
		Labels:      labels,
	}}

	sink := &fakeSink{}
	d, sock, logBuf, _ := testDaemon(t, newFakeRuntime(), opener, cfg, auth, sink)

	bundle, err := dialAndFetch(t, sock)
	if err == nil {
		bundle.Destroy()
		t.Fatal("want a refusal for an ungranted reference, got a bundle")
	}

	// An alert was raised.
	if sink.count() == 0 {
		t.Fatal("validation error raised no alert on the sink")
	}
	got := sink.all()[0]
	if got.Fields["class"] != "ungranted_ref" {
		t.Errorf("alert class = %q, want ungranted_ref", got.Fields["class"])
	}
	// It is sticky: the digest holds it.
	if len(d.sticky.list()) != 1 {
		t.Errorf("sticky store holds %d, want 1", len(d.sticky.list()))
	}
	// No secret value anywhere: the refusal happens before any decrypt, so the
	// ungranted source's value never touches the wire, the alert, or the logs.
	assertNoValue(t, "wire refusal", err.Error(), ungrantedVal)
	assertNoValue(t, "alert", sink.text(), ungrantedVal)
	assertNoValue(t, "daemon log", logBuf.String(), ungrantedVal)
}

// TestSocketHasItsModeFromTheStart pins that the socket is 0600 the moment it
// appears, and that berm changes no mode by path afterwards. What stands at the path
// by then may be a link that an app put there.
func TestSocketHasItsModeFromTheStart(t *testing.T) {
	dir := t.TempDir()
	in, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(in)
	if _, err := unix.InotifyAddWatch(in, dir, unix.IN_CREATE|unix.IN_ATTRIB); err != nil {
		t.Fatal(err)
	}

	s := &server{}
	path := filepath.Join(dir, "berm.sock")
	if err := s.listen(path, roleClient); err != nil {
		t.Fatal(err)
	}
	defer s.close()

	buf := make([]byte, 4096)
	n, err := unix.Read(in, buf)
	if err != nil {
		t.Fatalf("no event for the new socket: %v", err)
	}
	// Each event is the watch, a mask, a cookie and the length of the name after it.
	var masks []uint32
	for b := buf[:n]; len(b) >= unix.SizeofInotifyEvent; {
		masks = append(masks, binary.NativeEndian.Uint32(b[4:]))
		b = b[unix.SizeofInotifyEvent+binary.NativeEndian.Uint32(b[12:]):]
	}
	if !slices.Equal(masks, []uint32{unix.IN_CREATE}) {
		t.Errorf("events = %#x, want one IN_CREATE and no change of mode after it", masks)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode() != os.ModeSocket|0o600 {
		t.Errorf("mode = %v, want a socket with 0600", fi.Mode())
	}
}

// TestSocketReplacesWhatIsInItsPlace pins that berm starts whatever it finds where
// its socket goes, short of a folder with something in it, and that what a link
// leads to is left as it was.
func TestSocketReplacesWhatIsInItsPlace(t *testing.T) {
	for name, put := range map[string]func(path, other string) error{
		"nothing": func(string, string) error { return nil },
		"the socket of a berm that was killed": func(p, _ string) error {
			fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			return unix.Bind(fd, &unix.SockaddrUnix{Name: p})
		},
		"a link to a file":               func(p, other string) error { return os.Symlink(other, p) },
		"a link that leads nowhere":      func(p, other string) error { return os.Symlink(other+"-gone", p) },
		"a pipe":                         func(p, _ string) error { return syscall.Mkfifo(p, 0o644) },
		"the empty folder Docker leaves": func(p, _ string) error { return os.Mkdir(p, 0o755) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path, other := filepath.Join(dir, "berm.sock"), filepath.Join(t.TempDir(), "other")
			if err := os.WriteFile(other, []byte("not berm's"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := put(path, other); err != nil {
				t.Fatal(err)
			}
			s := &server{}
			if err := s.listen(path, roleClient); err != nil {
				t.Fatalf("berm did not start: %v", err)
			}
			defer s.close()
			if fi, err := os.Lstat(path); err != nil || fi.Mode() != os.ModeSocket|0o600 {
				t.Errorf("at the path: %v (%v), want a socket with 0600", fi, err)
			}
			c, err := net.Dial("unix", path)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			c.Close()
			fi, err := os.Stat(other)
			if err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(other); fi.Mode() != 0o644 || string(b) != "not berm's" {
				t.Errorf("the other file is now %v %q", fi.Mode(), b)
			}
		})
	}
}

// TestSocketRefusesAFolderItCantUse pins that berm does not start where it can't
// make its socket, says which socket, where and what to do, and deletes nothing.
func TestSocketRefusesAFolderItCantUse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "berm.sock")
	kept := filepath.Join(path, "kept")
	if err := os.MkdirAll(kept, 0o755); err != nil {
		t.Fatal(err)
	}
	s := &server{}
	err := s.listen(path, roleClient)
	if err == nil {
		s.close()
		t.Fatal("berm started")
	}
	for _, want := range []string{"client socket at " + path, "A folder with something in it is in the socket's place", "Remove it and start berm again"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("berm deleted what it does not own: %v", err)
	}
}

// socketMounts is a listing with berm, whose socket folder comes from own, and one
// other container with the mount m.
func socketMounts(own, m runtime.Mount) []runtime.Container {
	return []runtime.Container{
		{ID: "cid-berm", Name: "/proj-berm-1", Mounts: []runtime.Mount{
			{Type: runtime.MountBind, Source: "/srv/age", Destination: "/run/berm/age", ReadOnly: true}, own,
		}},
		{ID: "cid-app", Name: "/proj-app-1", Mounts: []runtime.Mount{
			{Type: runtime.MountTmpfs, Destination: "/run/berm"}, m,
		}},
	}
}

// TestSocketNotesNameWhoCanWrite pins which containers berm names for a writable
// mount of its socket's folder. Every listing has berm's own writable mount in it,
// which is never named.
func TestSocketNotesNameWhoCanWrite(t *testing.T) {
	const at = "/run/berm-sock"
	vol := func(name, dest string, ro bool) runtime.Mount {
		return runtime.Mount{Type: runtime.MountVolume, Name: name, Source: "/var/lib/docker/volumes/" + name + "/_data", Destination: dest, ReadOnly: ro}
	}
	bind := func(src, dest string, ro bool) runtime.Mount {
		return runtime.Mount{Type: runtime.MountBind, Source: src, Destination: dest, ReadOnly: ro}
	}
	for _, tc := range []struct {
		name     string
		own, app runtime.Mount
		named    bool
	}{
		{"the volume, writable", vol("p_sock", at, false), vol("p_sock", at, false), true},
		{"the volume, writable, elsewhere in the app", vol("p_sock", at, false), vol("p_sock", "/sockets", false), true},
		{"the volume, read-only", vol("p_sock", at, false), vol("p_sock", at, true), false},
		{"another volume at the same path", vol("p_sock", at, false), vol("q_sock", at, false), false},
		{"the volume by its folder on the host", vol("p_sock", at, false), bind("/var/lib/docker/volumes/p_sock/_data", at, false), true},
		{"every volume of the host", vol("p_sock", at, false), bind("/var/lib/docker/volumes", "/backup", false), false},
		{"a host folder, writable", bind("/run/berm", at, false), bind("/run/berm", at, false), true},
		{"a host folder, read-only", bind("/run/berm", at, false), bind("/run/berm", at, true), false},
		{"a host folder with a longer name", bind("/run/berm", at, false), bind("/run/berm-other", at, false), false},
		{"the socket alone", bind("/run/berm", at, false), bind("/run/berm/berm.sock", at+"/berm.sock", false), false},
		{"berm's wider folder, the app's own part of it", bind("/run", "/run", false), bind("/run/berm-sock", at, false), true},
		{"berm's wider folder, another part of it", bind("/run", "/run", false), bind("/run/app", "/run/app", false), false},
		{"berm's wider folder, all of it", bind("/run", "/run", false), bind("/run", "/hostrun", false), true},
		{"a socket folder that berm shares with nobody", bind("/srv/x", "/srv/x", false), bind("/run/berm-sock", at, false), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemon{sockPath: at + "/berm.sock", ownID: "cid-berm"}
			got := d.socketNotes(socketMounts(tc.own, tc.app))
			if !tc.named {
				if len(got) != 0 {
					t.Errorf("notes = %q, want none", got)
				}
				return
			}
			if len(got) != 1 || !strings.HasPrefix(got[0], Note) || !strings.Contains(got[0], `the container "proj-app-1" can write`) ||
				!strings.Contains(got[0], tc.app.Destination) || !strings.Contains(got[0], "Add :ro to that mount") {
				t.Errorf("notes = %q, want one that names proj-app-1, its mount and :ro", got)
			}
		})
	}
	t.Run("berm on the host itself", func(t *testing.T) {
		d := &Daemon{sockPath: at + "/berm.sock"}
		if got := d.socketNotes(socketMounts(bind("/other", "/other", false), bind(at, "/s", false))); len(got) != 1 {
			t.Errorf("notes = %q, want one", got)
		}
	})
}
