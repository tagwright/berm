// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tagwright/berm/internal/delivery"
)

// DefaultDeliveryRetryBackoff is how long a failed volume delivery is left alone
// before the reconcile retries it with the source unchanged. The existing
// intervals in the daemon (the 2s reconcile tick, the 30s client timeout) are
// retry cadences or deadlines, not a standing-failure backoff, and retrying a
// bad key every few seconds is the storm this exists to stop. Five minutes keeps
// a transient failure (a key mount that arrives late) from waiting long, while a
// permanent one costs a decrypt every five minutes instead of every two seconds.
// A changed source, or a fresh start event, retries at once regardless.
const DefaultDeliveryRetryBackoff = 5 * time.Minute

// deliveryErrorsFile is the name of the standing delivery errors file, written
// beside the heartbeat so `berm healthz` can read it from the same tmpfs.
const deliveryErrorsFile = "delivery-errors"

// deliveryFailure is one container's standing delivery failure.
type deliveryFailure struct {
	service string
	class   string
	sig     string // the source ciphertext signature the failure was seen with
	at      time.Time
	// hadManifest is whether the volume already held a manifest when the delivery
	// failed, so the manifest seen later says nothing about this failure.
	hadManifest bool
	// label marks a standing label or source error found by the reconcile, as
	// against a failed delivery. The reconcile replaces these each pass, so one
	// clears when the error does, and a delivery failure is left to its own
	// retry and clear.
	label bool
	// asked marks a request over a socket (client or hook mode) that berm could not
	// serve. berm can't retry it, so it stands until the container asks again and
	// is served, or goes.
	asked bool
}

// failureStore remembers each container's last failed delivery, so a failure that
// stands is published for healthz, and a volume delivery that failed is alerted
// and logged once and retried only when its source changes or the backoff passes. It
// holds names, class tokens and ciphertext hashes only, never a value. It is
// safe for concurrent use.
type failureStore struct {
	mu     sync.Mutex
	byCont map[string]deliveryFailure
}

func newFailureStore() *failureStore {
	return &failureStore{byCont: map[string]deliveryFailure{}}
}

// hold reports whether a delivery for the container should be skipped: it failed
// before with this same source signature and the backoff has not elapsed.
func (s *failureStore) hold(id, sig string, now time.Time, backoff time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.byCont[id]
	return ok && !f.label && f.sig == sig && now.Sub(f.at) < backoff
}

// record stores a failure and reports whether it is new news: a first failure,
// a changed source, or a changed class. A retry that fails the same way is not,
// so the caller stays quiet.
func (s *failureStore) record(id, service, class, sig string, hadManifest bool, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.byCont[id]
	s.byCont[id] = deliveryFailure{service: service, class: class, sig: sig, hadManifest: hadManifest, at: now}
	return !ok || prev.sig != sig || prev.class != class
}

// standingError is one label or source error newly seen by a reconcile pass.
type standingError struct {
	id, service, class string
}

// sync brings the store in line with one completed reconcile pass. standing is
// the label and source errors that pass found, keyed by container, and live is
// every container the runtime listed. A label error no longer standing clears,
// and any failure of a container that is gone clears with it. began is when the
// pass started, before its listing: a failure recorded after that by a start
// event may belong to a container too new for the listing, so it is kept. It
// returns the errors that are new this pass, sorted by container, so the caller
// logs each once rather than on every tick.
func (s *failureStore) sync(standing map[string]deliveryFailure, live map[string]struct{}, began time.Time) []standingError {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, f := range s.byCont {
		if _, ok := live[id]; !ok {
			if !f.at.After(began) {
				delete(s.byCont, id)
			}
			continue
		}
		if _, ok := standing[id]; !ok && f.label {
			delete(s.byCont, id)
		}
	}
	var added []standingError
	for id, f := range standing {
		prev, ok := s.byCont[id]
		if !ok || !prev.label || prev.class != f.class || prev.service != f.service {
			added = append(added, standingError{id: id, service: f.service, class: f.class})
		}
		f.label, f.at = true, began
		s.byCont[id] = f
	}
	sort.Slice(added, func(i, j int) bool { return added[i].id < added[j].id })
	return added
}

// recordAsked stores a request from a client- or hook-mode container that berm
// could not serve.
func (s *failureStore) recordAsked(id, service, class string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byCont[id] = deliveryFailure{service: service, class: class, at: now, asked: true}
}

// started drops a container's failure because it started again, except one from a
// request: the container asks as it starts, so its start event can arrive after
// the request that failed.
func (s *failureStore) started(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.byCont[id].asked {
		delete(s.byCont, id)
	}
}

func (s *failureStore) clear(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byCont, id)
}

// clearIfDelivered clears a container's delivery failure when its volume has
// since been filled by another container that shares it, or from outside the
// daemon. The manifest has to be news (there was none when the delivery failed,
// or the source has changed since) and has to list exactly what this container
// declared, from the sources as they are now. A manifest that proves less than
// that leaves the failure standing.
func (d *Daemon) clearIfDelivered(id string, plan delivery.Plan, manifestPath string) {
	f, ok := d.fails.delivery(id)
	if !ok || (f.hadManifest && f.sig == d.sourceSignature(plan)) {
		return
	}
	want, err := delivery.BuildManifest(plan, d.opener, d.now())
	if err != nil {
		return
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return
	}
	got, err := delivery.ParseManifest(data)
	if err != nil || !slices.Equal(got.Files, want.Files) || !slices.Equal(got.Renders, want.Renders) {
		return
	}
	d.fails.clear(id)
}

// delivery returns the container's standing delivery failure, if it has one.
func (s *failureStore) delivery(id string) (deliveryFailure, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.byCont[id]
	return f, ok && !f.label
}

// lines renders the standing failures, one sorted line each. A failed request says
// what clears it, since mending the cause does not.
func (s *failureStore) lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.byCont))
	for id, f := range s.byCont {
		l := fmt.Sprintf("container=%s service=%s class=%s", id, f.service, f.class)
		if f.asked {
			l += " (once this is fixed, start the container again)"
		}
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

// sourceSignature names the current state of a plan's sources: the ciphertext
// hash of each, read without decrypting, and the size and time of its key file. A
// source that cannot be hashed (missing file) signs as "unreadable", so it
// changes the moment the file appears. The key is part of it so that a delivery
// that failed for want of the key is retried when the key is back.
func (d *Daemon) sourceSignature(plan delivery.Plan) string {
	m, err := delivery.BuildManifest(plan, d.opener, d.now())
	if err != nil {
		return "unreadable"
	}
	var parts []string
	for _, f := range m.Files {
		parts = append(parts, f.Source+"="+f.CipherHash+d.keyStamp(f.Source))
	}
	for _, r := range m.Renders {
		parts = append(parts, r.Source+"="+r.CipherHash+d.keyStamp(r.Source))
	}
	for _, e := range m.Env {
		parts = append(parts, e.Source+"="+e.CipherHash+d.keyStamp(e.Source))
	}
	return strings.Join(parts, ",")
}

// keyStamp names the state of a source's key file: its size and time, or nothing
// when there is no such file.
func (d *Daemon) keyStamp(source string) string {
	_, path, _ := keyFile(d.berm, source)
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("@%d.%d", fi.Size(), fi.ModTime().UnixNano())
}

// writeDeliveryErrors publishes the standing delivery errors beside the
// heartbeat.
func (d *Daemon) writeDeliveryErrors() {
	d.writeReport(deliveryErrorsFile, d.fails.lines())
}

// ReadDeliveryErrors returns the standing delivery error lines published beside
// the heartbeat at heartbeatPath.
func ReadDeliveryErrors(heartbeatPath string) ([]string, error) {
	return readReport(heartbeatPath, deliveryErrorsFile)
}

// onceLog remembers which cause a container's notice was last logged for, so a
// line that would repeat on every reconcile tick is logged once per container
// and cause. It is safe for concurrent use.
type onceLog struct {
	mu   sync.Mutex
	seen map[string]string
}

func newOnceLog() *onceLog { return &onceLog{seen: map[string]string{}} }

// first reports whether this is the first time the container has been noted for
// this cause, and remembers it.
func (o *onceLog) first(id, cause string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if prev, ok := o.seen[id]; ok && prev == cause {
		return false
	}
	o.seen[id] = cause
	return true
}

// forget drops a container, so a later cause is logged again.
func (o *onceLog) forget(id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.seen, id)
}

// retain drops every container the runtime no longer lists.
func (o *onceLog) retain(live map[string]struct{}) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for id := range o.seen {
		if _, ok := live[id]; !ok {
			delete(o.seen, id)
		}
	}
}
