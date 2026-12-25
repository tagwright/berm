// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package cli

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/tagwright/berm/internal/daemon"
)

// oldHeartbeatPath is where the heartbeat was up to 00.01.00b4. Compose files from
// then may pass it to healthz, and the daemon writes nothing there any more.
const oldHeartbeatPath = "/run/berm-health/heartbeat"

// Healthz is the liveness probe behind `berm healthz`, meant to be run as a
// container healthcheck from inside the daemon's own container (the distroless
// image has no shell, so the check must be the berm binary itself). It reads the
// heartbeat the daemon writes once per reconcile pass and reports healthy only
// when that beat is fresh, which distinguishes a reconcile loop that is still
// ticking from one that has hung while its process lives on. A missing beat
// (daemon down, or its reconcile loop never started) and a stale beat both
// report unhealthy and return a non-error nil only when fresh; the returned
// error is what drives the command's non-zero exit.
//
// A standing delivery error (a failed decrypt, a missing key, a refused target, in
// client and hook mode as of the container's last request) also reports unhealthy
// while it stands, and so does a standing label or source error (a label that does
// not parse, a source that is not defined), naming the container, service and
// failure class, so a delivery that berm could not make pages through the health
// signal and clears when the delivery next succeeds, the error is fixed, or the
// container is gone. What goes wrong after berm sent the secrets, in the hook or in
// berm-client, is not seen here. docs/OPERATIONS.md lists what else is not. The
// heartbeat itself only advances on a reconcile pass that could list the
// containers, so a runtime that has gone away reads unhealthy as a stale beat. No
// compose in deploy/ gates an app on this daemon being healthy, so an unhealthy
// report never blocks another app's start.
//
// A missing age key is a fault of berm itself and not of one container, so it is
// said first and in words, in every delivery mode: a client- or hook-mode app
// asks for its secret only when it starts, and nothing else would show the key
// is gone until then.
//
// It reads the daemon's own small report files and nothing else: it opens no
// socket, loads no config, touches no key and decrypts nothing, so it can never
// surface a secret value. Its output names only paths, durations, container,
// service and class tokens, and the error of a runtime that does not answer.
func Healthz(w io.Writer, path string, staleAfter time.Duration, now time.Time) error {
	if path == oldHeartbeatPath {
		path = daemon.DefaultHeartbeatPath
	}
	keys, kerr := daemon.ReadKeyErrors(path)
	if kerr != nil {
		fmt.Fprintf(w, "berm: unhealthy: the key report beside %s is unreadable: %v\n", path, kerr)
		return fmt.Errorf("berm healthz: unreadable key report")
	}
	var notes []string
	keys = slices.DeleteFunc(keys, func(l string) bool {
		note := strings.HasPrefix(l, daemon.KeyNote)
		if note {
			notes = append(notes, l)
		}
		return note
	})
	fresh, age, err := daemon.HeartbeatFresh(path, now, staleAfter)
	if !fresh {
		// A pass that could not list the containers leaves its reason here. A pass
		// that hung leaves none, so the lines below speak for it.
		if why, werr := daemon.ReadRuntimeError(path); werr == nil && len(why) > 0 {
			printKeys(w, keys)
			fmt.Fprintf(w, "berm: unhealthy: berm can't see your containers. Is the runtime's socket mounted into berm, and does BERM_RUNTIME name the right one? %s\n", why[0])
			return fmt.Errorf("berm healthz: cannot list the containers")
		}
	}
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(w, "berm: unhealthy: no heartbeat at %s; berm is still starting, or it can't write there. Its log says which\n", path)
			return fmt.Errorf("berm healthz: no heartbeat at %s", path)
		}
		fmt.Fprintf(w, "berm: unhealthy: heartbeat at %s is unreadable: %v\n", path, err)
		return fmt.Errorf("berm healthz: unreadable heartbeat")
	}
	if !fresh && age < 0 {
		fmt.Fprintf(w, "berm: unhealthy: heartbeat at %s is %s ahead of the clock (threshold %s); the clock was set back and berm is stuck. Restart it\n",
			path, (-age).Round(time.Millisecond), staleAfter)
		return fmt.Errorf("berm healthz: heartbeat ahead of the clock")
	}
	if !fresh {
		fmt.Fprintf(w, "berm: unhealthy: heartbeat at %s is %s old (threshold %s); berm is stuck. Restart it\n",
			path, age.Round(time.Millisecond), staleAfter)
		return fmt.Errorf("berm healthz: stale heartbeat")
	}
	printKeys(w, keys)
	standing, rerr := daemon.ReadDeliveryErrors(path)
	if rerr != nil {
		fmt.Fprintf(w, "berm: unhealthy: the delivery error file beside %s is unreadable: %v\n", path, rerr)
		return fmt.Errorf("berm healthz: unreadable delivery errors")
	}
	if len(standing) > 0 {
		fmt.Fprintf(w, "berm: unhealthy: %d standing error(s), berm cannot deliver secrets to:\n", len(standing))
		for _, l := range standing {
			fmt.Fprintf(w, "  %s\n", l)
		}
		return fmt.Errorf("berm healthz: %d standing error(s)", len(standing))
	}
	if len(keys) > 0 {
		return fmt.Errorf("berm healthz: a key is missing or can't be used")
	}
	fmt.Fprintf(w, "berm: healthy: reconcile loop last beat %s ago (threshold %s)\n",
		age.Round(time.Millisecond), staleAfter)
	for _, l := range notes {
		fmt.Fprintf(w, "berm: %s\n", l)
	}
	return nil
}

// printKeys says what is wrong with berm's own keys, one line each.
func printKeys(w io.Writer, keys []string) {
	for _, l := range keys {
		fmt.Fprintf(w, "berm: unhealthy: %s\n", l)
	}
}
