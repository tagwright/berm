// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package cli

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/tagwright/berm/internal/daemon"
)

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
// A standing volume delivery error (a failed decrypt, a missing key, a refused
// target) also reports unhealthy while it stands, and so does a standing label
// or source error (a label that does not parse, a source that is not defined),
// naming the container, service and failure class, so a container whose secrets
// were not delivered pages through the health signal and clears when the
// delivery next succeeds, the error is fixed, or the container is gone. The
// heartbeat itself only advances on a reconcile pass that could list the
// containers, so a runtime that has gone away reads unhealthy as a stale beat. No
// compose in deploy/ gates an app on this daemon being healthy, so an unhealthy
// report never blocks another app's start.
//
// It reads two small files and nothing else: it opens no socket, loads no
// config, and decrypts nothing, so it can never surface a secret value. Its
// output names only paths, durations, and container, service and class tokens.
func Healthz(w io.Writer, path string, staleAfter time.Duration, now time.Time) error {
	fresh, age, err := daemon.HeartbeatFresh(path, now, staleAfter)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(w, "berm: unhealthy: no heartbeat at %s; the daemon reconcile loop is not running\n", path)
			return fmt.Errorf("berm healthz: no heartbeat at %s", path)
		}
		fmt.Fprintf(w, "berm: unhealthy: heartbeat at %s is unreadable: %v\n", path, err)
		return fmt.Errorf("berm healthz: unreadable heartbeat")
	}
	if !fresh {
		fmt.Fprintf(w, "berm: unhealthy: heartbeat at %s is %s old (threshold %s); the reconcile loop is not progressing\n",
			path, age.Round(time.Millisecond), staleAfter)
		return fmt.Errorf("berm healthz: stale heartbeat")
	}
	standing, rerr := daemon.ReadDeliveryErrors(path)
	if rerr != nil {
		fmt.Fprintf(w, "berm: unhealthy: the delivery error file beside %s is unreadable: %v\n", path, rerr)
		return fmt.Errorf("berm healthz: unreadable delivery errors")
	}
	if len(standing) > 0 {
		fmt.Fprintf(w, "berm: unhealthy: %d standing delivery error(s), no secret was delivered for:\n", len(standing))
		for _, l := range standing {
			fmt.Fprintf(w, "  %s\n", l)
		}
		return fmt.Errorf("berm healthz: %d standing delivery error(s)", len(standing))
	}
	fmt.Fprintf(w, "berm: healthy: reconcile loop last beat %s ago (threshold %s)\n",
		age.Round(time.Millisecond), staleAfter)
	return nil
}
