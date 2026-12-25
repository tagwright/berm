// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tagwright/core/runtime"
	"golang.org/x/sys/unix"

	"github.com/tagwright/berm/internal/delivery"
	"github.com/tagwright/berm/internal/hookd"
	"github.com/tagwright/berm/internal/label"
	"github.com/tagwright/berm/internal/resolve"
	"github.com/tagwright/berm/internal/wire"
)

// socketRole is which of the daemon's two sockets a connection arrived on. The
// two carry different trust models, so each serves exactly one request type:
//
//   - The client socket is shared with app containers (in client mode the
//     operator mounts it into every app). It serves only the fetch request,
//     whose caller identity comes from the kernel (SO_PEERCRED), never from the
//     request.
//   - The hook socket is reached only by the host-side OCI hook, at a path the
//     operator never shares with an app. It serves only the hook request, which
//     presents a container id and that container's annotations, and is trusted
//     because only the host hook can reach the socket.
//
// A hook request on the client socket is refused. Serving it would let any
// container on the shared socket present another service's berm.name and
// receive that service's secrets.
type socketRole int

const (
	roleClient socketRole = iota
	roleHook
)

func (r socketRole) String() string {
	switch r {
	case roleClient:
		return "client"
	case roleHook:
		return "hook"
	default:
		return "unknown"
	}
}

// admits is the daemon's socket policy: the client socket serves fetch requests
// only and the hook socket serves hook requests only. Anything else is refused.
func admits(role socketRole, rt wire.RequestType) bool {
	switch role {
	case roleClient:
		return rt == wire.RequestFetch
	case roleHook:
		return rt == wire.RequestHook
	default:
		return false
	}
}

// server is the berm unix-socket server. It accepts connections on the client
// socket and, when configured, the hook socket, reads one request frame per
// connection, and dispatches it if the socket it arrived on serves that request
// type: a fetch request runs the peer-authenticated client path, a hook request
// runs the trusted-injector hook path. One goroutine per connection, all
// cancellable through the serve context, clean shutdown on close.
type server struct {
	d *Daemon

	// admit is the socket policy consulted for every request. New sets it to
	// admits. It is a field so the trust-model guard test can wire in the
	// unpatched dispatch and prove the guard catches it.
	admit func(socketRole, wire.RequestType) bool

	lns []roleListener

	mu    sync.Mutex
	conns map[*net.UnixConn]struct{}
}

// roleListener is one bound socket and the role it serves.
type roleListener struct {
	ln   *net.UnixListener
	role socketRole
}

// listen binds a berm socket at path for role, with tight permissions: the
// parent directory is created 0700 and the socket is 0600, so only a process the
// operator granted socket access (the container's own uid, or root) can connect.
func (s *server) listen(path string, role socketRole) error {
	ln, err := bindSocket(path)
	if err != nil {
		return fmt.Errorf("daemon: can't make the %s socket at %s: %w%s", role, path, err, socketAdvice(err))
	}
	s.mu.Lock()
	s.lns = append(s.lns, roleListener{ln: ln, role: role})
	if s.conns == nil {
		s.conns = map[*net.UnixConn]struct{}{}
	}
	s.mu.Unlock()
	return nil
}

// bindSocket makes the socket at path. The folder can hold anything: a socket of
// the last run, what an app put there through a writable mount, or the empty folder
// Docker makes for a mount of a socket that is not there yet. All of those are
// removed, a link itself and never what it leads to. A folder with something in it
// stays, and berm does not start.
func bindSocket(path string) (*net.UnixListener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// The mode is set on the open socket before bind, which gives it to the file it
	// makes. A chmod of the path afterwards would follow a link put there meanwhile.
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) { err = unix.Fchmod(int(fd), 0o600) }); cerr != nil {
			return cerr
		}
		return err
	}}
	ln, err := lc.Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, err
	}
	return ln.(*net.UnixListener), nil
}

// socketAdvice says what to do about a socket that can't be made, for the causes
// whose own error text does not.
func socketAdvice(err error) string {
	switch {
	case errors.Is(err, unix.ENOTEMPTY):
		return ". A folder with something in it is in the socket's place. Remove it and start berm again"
	case errors.Is(err, unix.EROFS):
		return ". berm has to write in that folder, so berm's own mount of it can't be read-only. Only the apps' mounts are"
	case errors.Is(err, unix.EADDRINUSE):
		return ". Something else was put there while berm started. Find out what writes in that folder, then start berm again"
	}
	return ""
}

// socketNotes names every container that can change the folder of the client
// socket, one sorted Note each. An app only has to connect to the socket, which
// works over a read-only mount, and compose files up to 00.01.00b4 mounted the
// folder writable. A writable mount counts when it is the volume or the host folder
// that berm has its socket in. A container with a wider folder of the host, such as
// all volumes, is not named, nor is one that has only the socket itself.
//
// It works from the listing alone: an inspect of a container that waits for its
// hook would hang.
func (d *Daemon) socketNotes(containers []runtime.Container) []string {
	dir, err := filepath.Abs(filepath.Dir(d.sockPath))
	if err != nil {
		return nil
	}
	own := runtime.Mount{Source: dir, Destination: dir} // berm runs on the host itself
	if d.ownID != "" {
		own = runtime.Mount{}
		for _, c := range containers {
			if c.ID != d.ownID {
				continue
			}
			for _, m := range c.Mounts {
				if within(dir, m.Destination) && len(m.Destination) > len(own.Destination) {
					own = m
				}
			}
		}
	}
	rel, err := filepath.Rel(own.Destination, dir)
	if err != nil {
		return nil // no mount of berm's own holds the folder, so no container shares it
	}
	var out []string
	for _, c := range containers {
		if c.ID == d.ownID {
			continue
		}
		for _, m := range c.Mounts {
			sameVolume := m.Name != "" && m.Name == own.Name
			sameFolder := m.Source != "" && own.Source != "" &&
				within(m.Source, own.Source) && within(filepath.Join(own.Source, rel), m.Source)
			if m.ReadOnly || !(sameVolume || sameFolder) {
				continue
			}
			out = append(out, fmt.Sprintf("%sthe container %q can write in the folder with berm's socket, at %q, and only has to connect. Add :ro to that mount and recreate the container",
				Note, strings.TrimPrefix(c.Name, "/"), m.Destination))
		}
	}
	sort.Strings(out)
	return out
}

// within reports whether the absolute path is dir or inside it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

// serve runs one accept loop per bound socket until ctx is cancelled or the
// listeners close, then waits for every in-flight connection.
func (s *server) serve(ctx context.Context) {
	s.mu.Lock()
	lns := append([]roleListener(nil), s.lns...)
	s.mu.Unlock()

	var wg sync.WaitGroup
	for _, l := range lns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.acceptLoop(ctx, l)
		}()
	}
	wg.Wait()
}

// acceptLoop accepts connections on one socket. Each accepted connection is
// handled on its own goroutine, tagged with the socket's role. A cancelled
// context makes the loop exit cleanly rather than treat the close-induced
// accept error as a failure.
func (s *server) acceptLoop(ctx context.Context, l roleListener) {
	var wg sync.WaitGroup
	for {
		conn, err := l.ln.AcceptUnix()
		if err != nil {
			select {
			case <-ctx.Done():
			default:
				if !errors.Is(err, net.ErrClosed) {
					s.d.log.Error("accept failed", "socket", l.role.String(), "err", err.Error())
				}
			}
			wg.Wait()
			return
		}
		s.track(conn)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.untrack(conn)
			defer conn.Close()
			s.handle(ctx, conn, l.role)
		}()
	}
}

// close shuts every listener and every live connection, unblocking the accept
// loops and any in-flight read.
func (s *server) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.lns {
		l.ln.Close()
	}
	for c := range s.conns {
		c.Close()
	}
}

func (s *server) track(c *net.UnixConn) {
	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
}

func (s *server) untrack(c *net.UnixConn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

// handle reads and dispatches one request on conn, which arrived on a socket of
// the given role. It reads the frame header first and refuses a request type
// the socket does not serve before reading anything else, so a hook frame on
// the client socket never reaches the hook path. Any protocol-level error is
// logged and the connection dropped; a resolve or delivery error is reported to
// the client as a scrubbed WriteError and alerted through the sink.
func (s *server) handle(ctx context.Context, conn *net.UnixConn, role socketRole) {
	rt, err := wire.ReadRequestHeader(conn)
	if err != nil {
		s.d.log.Warn("bad request header", "socket", role.String(), "err", err.Error())
		return
	}
	if !s.admit(role, rt) {
		s.d.log.Warn("request refused: this socket does not serve its type",
			"socket", role.String(), "request", requestName(rt))
		refuseAndDrain(conn, "request type not served on this socket")
		return
	}
	switch rt {
	case wire.RequestFetch:
		s.handleFetch(ctx, conn)
	case wire.RequestHook:
		s.handleHook(ctx, conn)
	}
}

// refuseDrainLimit and refuseDrainTimeout bound how much of a refused request
// the daemon reads and discards, and for how long, before it closes the
// connection.
const (
	refuseDrainLimit   = 64 << 10
	refuseDrainTimeout = 2 * time.Second
)

// refuseAndDrain sends a refusal for a request whose body was never read, then
// closes the write side and discards what the peer is still sending, bounded in
// bytes and time. A peer that writes its whole request before reading (berm-hook
// does) then reads the refusal reason instead of failing on a broken pipe. The
// discarded bytes are never parsed.
func refuseAndDrain(conn *net.UnixConn, reason string) {
	_ = wire.WriteError(conn, reason)
	_ = conn.CloseWrite()
	_ = conn.SetReadDeadline(time.Now().Add(refuseDrainTimeout))
	_, _ = io.CopyN(io.Discard, conn, refuseDrainLimit)
}

// requestName is a log token for a request type.
func requestName(rt wire.RequestType) string {
	switch rt {
	case wire.RequestFetch:
		return "fetch"
	case wire.RequestHook:
		return "hook"
	default:
		return "unknown"
	}
}

// handleFetch runs the peer-authenticated client path. It authenticates the peer
// by SO_PEERCRED (failing closed on any ambiguity), resolves the caller's own
// plan from the labels the authenticator read, builds the caller's bundle, and
// serializes it, then destroys the bundle. A validation error yields a scrubbed
// WriteError to the client AND a skip-and-alert through the sink. The caller's
// arrival clears its client-timeout expectation.
func (s *server) handleFetch(ctx context.Context, conn *net.UnixConn) {
	id, err := s.d.auth.Authenticate(ctx, conn)
	if err != nil {
		// Fail closed on any auth ambiguity. The peer is not a resolvable
		// container, so we never guess an identity: refuse without disclosing why.
		s.d.log.Warn("peer authentication failed", "err", err.Error())
		_ = wire.WriteError(conn, "unauthenticated")
		return
	}

	// The caller's fetch arrived: clear its client-timeout expectation before any
	// resolve work, so even a caller whose plan fails validation is not also
	// flagged as a missing wrapper.
	s.d.tracker.arrived(id.ContainerID)

	plan, rerr := resolve.Resolve(resolve.Input{
		Labels:          id.Labels,
		ContainerID:     id.ContainerID,
		Service:         id.ServiceName,
		Config:          s.d.berm,
		DefaultDelivery: s.d.defDeliv,
	})
	if rerr != nil {
		reason := s.d.alertValidation(ctx, id.ContainerID, id.ServiceName, rerr)
		_ = wire.WriteError(conn, reason)
		return
	}
	if plan == nil {
		// A fetch from a container that is not berm-enabled. Refuse plainly.
		_ = wire.WriteError(conn, "container is not berm-enabled")
		return
	}

	dplan := plan.ToDelivery()
	bundle, err := delivery.BuildBundle(ctx, id.ServiceName, dplan, s.d.opener, s.d.now())
	if err != nil {
		reason := s.d.requestFailed(ctx, id.ContainerID, id.ServiceName, err)
		_ = wire.WriteError(conn, reason)
		return
	}
	defer bundle.Destroy()

	if err := wire.EncodeBundle(conn, bundle); err != nil {
		s.d.log.Error("encode bundle failed", "container", id.ContainerID, "err", err.Error())
		return
	}
	s.recordFromBundleManifest(id.ContainerID, bundle)
}

// handleHook runs the trusted-injector hook path, reached only from the hook
// socket (see admits). It reads the presented container id and the container's
// OCI annotations, and asks the hook handler to derive the identity, validate,
// resolve, and build that container's file bundle from those annotations (no
// runtime inspect: that would deadlock against the create the pre-start hook is
// blocking). The annotations are taken as given because only the host hook can
// reach the hook socket. A not-enabled or not-hook-mode
// container is a clean skip (logged, no alert); a validation error is
// skip-and-alert; a built bundle is serialized and recorded.
func (s *server) handleHook(ctx context.Context, conn *net.UnixConn) {
	cid, annotations, err := wire.ReadHookBody(conn)
	if err != nil {
		s.d.log.Warn("bad hook request", "err", err.Error())
		_ = wire.WriteError(conn, "bad hook request")
		return
	}

	bundle, err := s.d.hookd.Handle(ctx, cid, annotations, s.d.now())
	if err != nil {
		// A hook that fired for a non-berm or non-hook container is a benign
		// misconfiguration: refuse it without an alert storm. A genuine
		// validation or delivery error is alerted.
		if errors.Is(err, hookdNotEnabled) || errors.Is(err, hookdNotHookMode) {
			s.d.log.Info("hook skip", "container", cid, "reason", err.Error())
			_ = wire.WriteError(conn, "not a hook-mode berm container")
			return
		}
		service, _ := hookd.ServiceName(cid, annotations)
		reason := s.d.requestFailed(ctx, cid, service, err)
		_ = wire.WriteError(conn, reason)
		return
	}
	defer bundle.Destroy()

	if err := wire.EncodeBundle(conn, bundle); err != nil {
		s.d.log.Error("encode hook bundle failed", "container", cid, "err", err.Error())
		return
	}
	s.recordFromBundleManifest(cid, bundle)
}

// requestFailed handles a request that got no secrets. A classified validation
// error is a request berm refused (not entitled, a bad label), so it is alerted and
// no more. Anything else is berm failing at its work, and also stands for
// `berm healthz`, since with a wrong key every app fails this way and nothing else
// would show it. It returns the reason that may go back over the wire.
func (d *Daemon) requestFailed(ctx context.Context, containerID, service string, err error) string {
	if _, refused := label.AsError(err); !refused {
		d.fails.recordAsked(containerID, service, failureClass(err), d.now())
		d.writeDeliveryErrors()
	}
	return d.alertValidation(ctx, containerID, service, err)
}

// recordFromBundleManifest parses the non-secret manifest the bundle carries and
// records the injection in the staleness ledger. The manifest holds names,
// paths, and ciphertext hashes only, never a value, so parsing and recording it
// leaks nothing. A malformed manifest is logged and skipped rather than fatal:
// the secret was already delivered, and a ledger gap is a staleness-report
// concern, not a delivery failure.
func (s *server) recordFromBundleManifest(containerID string, bundle *wire.Bundle) {
	m, err := delivery.ParseManifest(bundle.Manifest)
	if err != nil {
		s.d.log.Error("parse delivered manifest for ledger failed", "container", containerID, "err", err.Error())
		return
	}
	s.d.recordInjection(m)
}
