// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tagwright/berm/internal/backend"
	"github.com/tagwright/berm/internal/config"
	"github.com/tagwright/berm/internal/wire"
)

// DefaultHeartbeatPath is where the daemon writes its liveness heartbeat: a tiny
// file in memory, updated after every reconcile pass. It is NOT a secret (it
// holds only a timestamp), so it lives well away from the secret paths, and
// `berm healthz` reads it to tell a reconcile loop that is still ticking from
// one that has hung.
//
// It sits under /dev/shm because Docker and Podman mount that as writable memory
// in every container, a read-only one included. A path that needs a mount of its
// own would read unhealthy in every deployment whose compose file predates it.
const DefaultHeartbeatPath = "/dev/shm/berm-health/heartbeat"

// keyErrorsFile and runtimeErrorFile sit beside the heartbeat, one plain line
// per fault of berm itself, as the last reconcile pass found it, and in the first
// one the notes too. A container's
// own failure goes in deliveryErrorsFile instead.
const (
	keyErrorsFile    = "key-errors"
	runtimeErrorFile = "runtime-error"
)

// DefaultHeartbeatStaleAfter is how old the heartbeat may be before `berm
// healthz` reports the daemon unhealthy. It is three reconcile intervals, so a
// single slow or skipped pass never trips a false alarm but a genuinely hung
// reconcile loop is caught within a few seconds. It tracks DefaultReconcileInterval.
const DefaultHeartbeatStaleAfter = 3 * DefaultReconcileInterval

// WriteHeartbeat atomically writes t as the daemon's liveness heartbeat at path.
// It reuses the shared tmpfs writer (temp-then-rename within the destination
// directory) so a reader never observes a partial file, and it chowns the file
// to the calling process's own uid, which never needs privilege. The heartbeat
// is not a secret, so the tmpfs guarantee is not enforced here (its value is a
// timestamp, never plaintext); keeping it on tmpfs is a deploy-mount concern,
// documented for the operator, not a write-time refusal that would couple
// liveness reporting to a mount check.
func WriteHeartbeat(path string, t time.Time) error {
	owner := strconv.Itoa(os.Getuid())
	return wire.WriteBytesFile(path, owner, "0644", false, []byte(strconv.FormatInt(t.UnixNano(), 10)+"\n"))
}

// ReadHeartbeat reads and parses the timestamp the daemon last wrote to path. A
// missing file returns an error that os.IsNotExist reports true for, so the
// caller can distinguish "daemon never started or its reconcile loop is not
// running" from a merely stale beat.
func ReadHeartbeat(path string) (time.Time, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	ns, perr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if perr != nil {
		return time.Time{}, fmt.Errorf("heartbeat: %q is not a valid timestamp: %w", path, perr)
	}
	return time.Unix(0, ns).UTC(), nil
}

// HeartbeatFresh reports whether the heartbeat at path was written within
// staleAfter of now, along with its age. A fresh heartbeat proves the daemon's
// reconcile loop completed a pass recently, which is the liveness signal a bare
// process check cannot give: a hung-but-running daemon stops beating while its
// PID lives on. A clock set back a little since the write yields an age of zero
// rather than a spurious staleness. A beat further ahead than staleAfter is not
// fresh: a running loop replaces it within one interval, and a hung one would read
// healthy until the clock caught up.
func HeartbeatFresh(path string, now time.Time, staleAfter time.Duration) (fresh bool, age time.Duration, err error) {
	hb, err := ReadHeartbeat(path)
	if err != nil {
		return false, 0, err
	}
	age = now.Sub(hb)
	if age < 0 && age >= -staleAfter {
		age = 0
	}
	return age >= 0 && age <= staleAfter, age, nil
}

// beat records one liveness heartbeat with the daemon's clock. It is called once
// per reconcile pass, so the timestamp only advances while the reconcile
// goroutine is actually running; a hung pass stops updating it and healthz goes
// stale. A write failure is logged and swallowed: it must never take the daemon
// down, and a heartbeat that stops appearing is itself the signal healthz reads.
func (d *Daemon) beat() {
	if d.heartbeatPath == "" {
		return
	}
	d.writeDeliveryErrors()
	if err := WriteHeartbeat(d.heartbeatPath, d.now()); err != nil {
		d.log.Warn("heartbeat write failed", "path", d.heartbeatPath, "err", err.Error())
	}
}

// writeReport publishes lines in the named file beside the heartbeat, for
// `berm healthz` to read. No lines is an empty file, which reads as no fault.
func (d *Daemon) writeReport(name string, lines []string) {
	if d.heartbeatPath == "" {
		return
	}
	path := filepath.Join(filepath.Dir(d.heartbeatPath), name)
	body := strings.Join(lines, "\n")
	if body != "" {
		body += "\n"
	}
	if err := wire.WriteBytesFile(path, strconv.Itoa(os.Getuid()), "0644", false, []byte(body)); err != nil {
		d.log.Warn("health report write failed", "path", path, "err", err.Error())
	}
}

// readReport returns the lines of the named file beside the heartbeat. A missing
// file is none: a daemon that has not finished a pass has published nothing.
func readReport(heartbeatPath, name string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(filepath.Dir(heartbeatPath), name))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out, nil
}

// ReadKeyErrors returns what is wrong with berm's own age keys, one line each, and
// the notes, which start with Note and are no fault.
func ReadKeyErrors(heartbeatPath string) ([]string, error) {
	return readReport(heartbeatPath, keyErrorsFile)
}

// ReadRuntimeError returns why the last reconcile pass could not list the
// containers, or nothing when it could.
func ReadRuntimeError(heartbeatPath string) ([]string, error) {
	return readReport(heartbeatPath, runtimeErrorFile)
}

// Note starts a line of the key report that is no fault: a key berm lacks and no
// container on this host needs, or a container that can write in the folder with
// berm's socket.
const Note = "note: "

// checkSetup looks at the age keys the sources use, publishes what is wrong with
// them and logs it once, along with the notes on berm's socket. It runs every pass and in every delivery mode, since a
// client- or hook-mode app asks for its secret only when it starts, and berm
// without its key would read healthy until then.
func (d *Daemon) checkSetup() {
	lines := append(keyErrors(d.berm, d.inUse), d.sockNotes...)
	fault := func(l string) bool { return !strings.HasPrefix(l, Note) }
	for _, l := range lines {
		if slices.Contains(d.keyErrs, l) {
			continue
		}
		if fault(l) {
			d.log.Error(l)
		} else {
			d.log.Info(l)
		}
	}
	if !slices.ContainsFunc(lines, fault) && slices.ContainsFunc(d.keyErrs, fault) {
		d.log.Info("berm has every key its containers need again")
	}
	d.keyErrs = lines
	d.writeReport(keyErrorsFile, lines)
}

// keyErrors names every age key that a source uses and berm does not have, one
// sorted line each. A key no source uses is left out: nothing depends on it.
//
// A key is a fault when a container on this host, running or not, uses one of its
// sources, or when berm has no working key at all, as on a new server whose apps
// are not created yet. Otherwise it is a Note: one berm.yml may serve several
// hosts that each hold only their own key, and berm there does all its work.
func keyErrors(cfg *config.Config, inUse map[string]bool) []string {
	faults, notes := map[string]bool{}, map[string]string{}
	working := false
	for source := range cfg.Sources {
		l := keyError(cfg, source)
		if l == "" {
			working = true
			continue
		}
		name, _, _ := keyFile(cfg, source)
		faults[l] = faults[l] || inUse[source]
		notes[l] = fmt.Sprintf("%sthe age key %q is missing or can't be read, and no container here needs it", Note, name)
	}
	var out []string
	for l, used := range faults {
		if working && !used {
			l = notes[l]
		}
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

// keyError says what is wrong with the key file of one source, or nothing. It
// opens the file to learn whether it may be read, and reads none of it: the key
// stays out of this process. A folder is what Docker leaves where it was told to
// mount a file that is not there.
func keyError(cfg *config.Config, source string) string {
	name, path, ok := keyFile(cfg, source)
	if !ok {
		return fmt.Sprintf("berm.yml gives no path for the age key %q, which a source uses", name)
	}
	const missing = "berm's key is missing: "
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return missing + path
	case err != nil:
		return unreadable(path, err)
	case fi.IsDir():
		return missing + path + " (a folder is there, not a file)"
	case !fi.Mode().IsRegular():
		return missing + path + " (what is there is not a file)"
	case fi.Size() == 0:
		return missing + path + " (the file is empty)"
	}
	f, err := os.Open(path)
	if err != nil {
		return unreadable(path, err)
	}
	f.Close()
	return ""
}

// unreadable words a key file that is there but closed to berm. It does not say
// missing: making a new key is the wrong repair for a wrong permission.
func unreadable(path string, err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return fmt.Sprintf("berm can't read its key: %s: %v", path, err)
}

// keyFile resolves the age key a source uses to its name and path. ok is false
// when berm.yml does not list the key.
func keyFile(cfg *config.Config, source string) (name, path string, ok bool) {
	name = cfg.Sources[source].AgeKey
	if name == "" {
		name = backend.DefaultAgeKey
	}
	path, ok = cfg.AgeKeys[name]
	return name, path, ok
}
