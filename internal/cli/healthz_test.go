// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tagwright/core/runtime"
	"github.com/tagwright/core/runtime/runtimetest"
	"gopkg.in/yaml.v3"

	"github.com/tagwright/berm/internal/backend"
	"github.com/tagwright/berm/internal/config"
	"github.com/tagwright/berm/internal/daemon"
)

const healthzStaleAfter = 6 * time.Second

// TestHealthzFreshIsHealthy pins the healthy path: a fresh heartbeat exits with
// no error (a zero exit for the healthcheck) and prints a healthy line.
func TestHealthzFreshIsHealthy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "heartbeat")
	base := time.Unix(1735689600, 0).UTC()
	if err := daemon.WriteHeartbeat(path, base); err != nil {
		t.Fatalf("WriteHeartbeat: %v", err)
	}

	var buf bytes.Buffer
	err := Healthz(&buf, path, healthzStaleAfter, base.Add(2*time.Second))
	if err != nil {
		t.Fatalf("fresh heartbeat should be healthy (nil error), got %v", err)
	}
	if !strings.HasPrefix(buf.String(), "berm: healthy") {
		t.Errorf("output = %q, want a healthy line", buf.String())
	}
}

// TestHealthzOldHeartbeatPath pins that a healthcheck written for an earlier
// berm, which names the path the heartbeat had then, looks where it is written
// now. The clock is a day ahead, so the answer names the path whether or not a
// berm runs here.
func TestHealthzOldHeartbeatPath(t *testing.T) {
	var buf bytes.Buffer
	err := Healthz(&buf, "/run/berm-health/heartbeat", healthzStaleAfter, time.Now().Add(24*time.Hour))
	if err == nil || !strings.Contains(buf.String(), "heartbeat at "+daemon.DefaultHeartbeatPath) {
		t.Errorf("the old path: %q (err %v), want a look at %s", buf.String(), err, daemon.DefaultHeartbeatPath)
	}
	// No other path is changed.
	other := filepath.Join(t.TempDir(), "heartbeat")
	buf.Reset()
	if err := Healthz(&buf, other, healthzStaleAfter, time.Now()); err == nil || !strings.Contains(buf.String(), "heartbeat at "+other) {
		t.Errorf("another path: %q (err %v), want a look at %s", buf.String(), err, other)
	}
}

// TestHealthzStaleIsUnhealthy pins the stale path: a heartbeat older than the
// threshold returns an error (nonzero exit) and says so.
func TestHealthzStaleIsUnhealthy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "heartbeat")
	base := time.Unix(1735689600, 0).UTC()
	if err := daemon.WriteHeartbeat(path, base); err != nil {
		t.Fatalf("WriteHeartbeat: %v", err)
	}

	var buf bytes.Buffer
	err := Healthz(&buf, path, healthzStaleAfter, base.Add(30*time.Second))
	if err == nil {
		t.Fatal("a stale heartbeat must be unhealthy (nonzero exit)")
	}
	out := buf.String()
	if !strings.HasPrefix(out, "berm: unhealthy") || !strings.Contains(out, "old") {
		t.Errorf("output = %q, want an unhealthy/stale line", out)
	}

	// A hung berm under a clock that was set back an hour.
	buf.Reset()
	if err := Healthz(&buf, path, healthzStaleAfter, base.Add(-time.Hour)); err == nil || !strings.Contains(buf.String(), "is 1h0m0s ahead of the clock") {
		t.Errorf("a beat an hour ahead: %q (err %v), want unhealthy", buf.String(), err)
	}
}

// TestHealthzMissingIsUnhealthy pins that a missing heartbeat (daemon down or
// its reconcile loop never running) is unhealthy, not mistaken for healthy.
func TestHealthzMissingIsUnhealthy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "never-written")

	var buf bytes.Buffer
	err := Healthz(&buf, path, healthzStaleAfter, time.Now())
	if err == nil {
		t.Fatal("a missing heartbeat must be unhealthy (nonzero exit)")
	}
	out := buf.String()
	if !strings.HasPrefix(out, "berm: unhealthy") || !strings.Contains(out, "no heartbeat") {
		t.Errorf("output = %q, want an unhealthy/no-heartbeat line", out)
	}
}

// TestHealthzOutputNamesNoSecret is a belt-and-suspenders check that healthz
// output is structural only: it names the path and durations and nothing that
// could be a secret. A corrupt heartbeat body must not be echoed as content.
func TestHealthzCorruptIsUnhealthy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "heartbeat")
	if err := os.WriteFile(path, []byte("garbage\n"), 0o644); err != nil {
		t.Fatalf("seed corrupt heartbeat: %v", err)
	}

	var buf bytes.Buffer
	err := Healthz(&buf, path, healthzStaleAfter, time.Now())
	if err == nil {
		t.Fatal("a corrupt heartbeat must be unhealthy (nonzero exit)")
	}
	if !strings.HasPrefix(buf.String(), "berm: unhealthy") {
		t.Errorf("output = %q, want an unhealthy line", buf.String())
	}
}

// TestHealthzStandingDeliveryErrorIsUnhealthy pins that a fresh heartbeat with a
// standing delivery error reports unhealthy (so a container healthcheck, and
// beacon watching it, pages), names the error, and is healthy again once the
// daemon clears the error file.
func TestHealthzStandingDeliveryErrorIsUnhealthy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "heartbeat")
	base := time.Unix(1735689600, 0).UTC()
	if err := daemon.WriteHeartbeat(path, base); err != nil {
		t.Fatalf("WriteHeartbeat: %v", err)
	}
	errFile := filepath.Join(dir, "delivery-errors")
	if err := os.WriteFile(errFile, []byte("container=c1 service=webapp class=decrypt_failed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	err := Healthz(&buf, path, healthzStaleAfter, base.Add(2*time.Second))
	if err == nil {
		t.Fatalf("a standing delivery error must be unhealthy, output %q", buf.String())
	}
	if out := buf.String(); !strings.HasPrefix(out, "berm: unhealthy") || !strings.Contains(out, "webapp") || !strings.Contains(out, "decrypt_failed") {
		t.Errorf("output = %q, want an unhealthy line naming the service and class", out)
	}

	if err := os.WriteFile(errFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := Healthz(&buf, path, healthzStaleAfter, base.Add(2*time.Second)); err != nil {
		t.Fatalf("cleared delivery errors should be healthy, got %v: %s", err, buf.String())
	}
}

// --- a running daemon, read the way the container healthcheck reads it ------

// healthRig is a real daemon over the shared fake runtime, on its own reconcile
// loop, with one source and one key file on disk.
type healthRig struct {
	rt     *runtimetest.Runtime
	beat   string
	key    string
	logs   *syncBuffer
	volume string
}

// syncBuffer is a log sink the daemon writes while the test reads.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// keyedOpener stands in for the sops backend: it fails the way the backend does
// while the key file is gone, and delivers a fixed value while it is there.
type keyedOpener struct{ key string }

func (o keyedOpener) SourceCipherHash(string) (string, error) { return "sha256:fixed", nil }
func (o keyedOpener) OpenSource(ctx context.Context, name string) (backend.Opened, error) {
	if _, err := os.Stat(o.key); err != nil {
		return nil, backend.ErrUnknownAgeKey
	}
	return fixedOpened{}, nil
}

type fixedOpened struct{}

func (fixedOpened) Format() backend.SourceFormat          { return backend.FormatDotenv }
func (fixedOpened) Keys() ([]string, error)               { return []string{"TOKEN"}, nil }
func (fixedOpened) Value(string) ([]byte, error)          { return []byte("rig-value"), nil }
func (fixedOpened) Payload() ([]byte, error)              { return nil, backend.ErrWrongFormat }
func (fixedOpened) WritePayload(io.Writer) (int64, error) { return 0, backend.ErrWrongFormat }
func (fixedOpened) Close() error                          { return nil }
func (fixedOpened) WriteValue(w io.Writer, _ string) (int64, error) {
	n, err := io.WriteString(w, "rig-value")
	return int64(n), err
}

func newHealthRig(t *testing.T, mode string, edit func(*config.Config)) *healthRig {
	t.Helper()
	// Volume mode refuses a target that is not in memory, so the rig lives there.
	dir, err := os.MkdirTemp("/dev/shm", "berm-health-rig-")
	if err != nil {
		t.Skipf("needs a writable /dev/shm: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	r := &healthRig{
		rt: runtimetest.New(), beat: filepath.Join(dir, "health", "heartbeat"),
		key: filepath.Join(dir, "age", "default.key"), logs: &syncBuffer{},
		volume: filepath.Join(dir, "volumes", "berm-webapp"),
	}
	for _, d := range []string{filepath.Dir(r.key), r.volume} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r.putKey(t)
	cfg := &config.Config{
		AgeKeys: map[string]string{"default": r.key},
		Sources: map[string]config.Source{"webapp": {File: "webapp.sops.env"}},
		Globals: config.Globals{DefaultDelivery: mode, ClientTimeout: time.Minute},
	}
	if edit != nil {
		edit(cfg)
	}
	if _, ok := cfg.Sources["webapp"]; ok { // else a berm with no app yet
		r.rt.Containers = []runtime.Container{{
			ID: "cid-webapp", Name: "/webapp", Service: "webapp", State: "running",
			Labels: map[string]string{"berm.enable": "true", "berm.file.token.from": "TOKEN"},
		}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- daemon.Run(ctx, daemon.Config{
			Runtime: r.rt, Berm: cfg, Opener: keyedOpener{r.key},
			SocketPath:        filepath.Join(dir, "sock", "berm.sock"),
			LedgerPath:        filepath.Join(dir, "ledger.json"),
			VolumeMountRoot:   filepath.Join(dir, "volumes"),
			HeartbeatPath:     r.beat,
			ReconcileInterval: 20 * time.Millisecond,
			Logger:            slog.New(slog.NewTextHandler(r.logs, nil)),
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("daemon: %v", err)
		}
	})
	return r
}

func (r *healthRig) putKey(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(r.key, []byte("KEY-BODY-NEVER-SHOWN\n"), 0o400); err != nil {
		t.Fatal(err)
	}
}

func (r *healthRig) healthz() (string, error) {
	var buf bytes.Buffer
	err := Healthz(&buf, r.beat, healthzStaleAfter, time.Now())
	return buf.String(), err
}

// until polls healthz until ok accepts it, for at most the six seconds in which
// healthz has to notice a change, and returns the output that was accepted.
func (r *healthRig) until(t *testing.T, what string, ok func(out string, err error) bool) string {
	t.Helper()
	var out string
	var err error
	for end := time.Now().Add(healthzStaleAfter); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if out, err = r.healthz(); ok(out, err) {
			return out
		}
	}
	t.Fatalf("%s: healthz still says %q (err %v)", what, out, err)
	return ""
}

func isHealthy(out string, err error) bool {
	return err == nil && strings.HasPrefix(out, "berm: healthy")
}

// TestHealthzMissingKey pins that berm without its own key is unhealthy in every
// delivery mode, in the words the recovery text quotes and with the path of the
// file, though no app has asked for a secret. It is healthy again when the key is
// back, and the log says the fault once.
func TestHealthzMissingKey(t *testing.T) {
	for _, mode := range []string{"client", "hook", "volume"} {
		t.Run(mode, func(t *testing.T) {
			r := newHealthRig(t, mode, nil)
			r.until(t, "key in place", isHealthy)

			if mode == "volume" {
				// A volume that still has to be filled when the key is gone: the failed
				// delivery must not outlive the missing key.
				os.Remove(r.key)
				os.Remove(filepath.Join(r.volume, "manifest"))
			} else if err := os.Rename(r.key, r.key+".away"); err != nil {
				t.Fatal(err)
			}
			want := "berm: unhealthy: berm's key is missing: " + r.key + "\n"
			r.until(t, "key moved away", func(out string, err error) bool {
				return err != nil && strings.HasPrefix(out, want)
			})
			time.Sleep(100 * time.Millisecond) // several more passes
			if n := strings.Count(r.logs.String(), "key is missing"); n != 1 {
				t.Errorf("the log names the missing key %d times, want once:\n%s", n, r.logs)
			}

			r.putKey(t)
			r.until(t, "key put back", isHealthy)
			if out := r.logs.String(); strings.Contains(out, "KEY-BODY") {
				t.Errorf("the key's contents reached the log:\n%s", out)
			}
		})
	}
}

// TestHealthzKeyFaults pins the other ways berm can be without its key, each in
// one line that names the path, and the setups that need no key and must not be
// called unhealthy for it.
func TestHealthzKeyFaults(t *testing.T) {
	replace := func(f func(key string) error) func(*testing.T, *healthRig) {
		return func(t *testing.T, r *healthRig) {
			t.Helper()
			if err := os.Remove(r.key); err != nil {
				t.Fatal(err)
			}
			if err := f(r.key); err != nil {
				t.Fatal(err)
			}
		}
	}
	bad := []struct {
		name  string
		edit  func(*config.Config)
		spoil func(*testing.T, *healthRig)
		want  string
	}{
		{"a folder in its place", nil, replace(func(k string) error { return os.Mkdir(k, 0o755) }),
			"berm's key is missing: KEY (a folder is there, not a file)"},
		{"an empty file", nil, replace(func(k string) error { return os.WriteFile(k, nil, 0o400) }),
			"berm's key is missing: KEY (the file is empty)"},
		{"a link to itself", nil, replace(func(k string) error { return os.Symlink(k, k) }),
			"berm can't read its key: KEY: too many levels of symbolic links"},
		{"a key berm.yml does not list", func(c *config.Config) {
			c.Sources["webapp"] = config.Source{File: "webapp.sops.env", AgeKey: "offsite"}
		}, nil, `berm.yml gives no path for the age key "offsite", which a source uses`},
		{"no app yet, on a new server", func(c *config.Config) {
			c.Sources = map[string]config.Source{"other": {File: "other.sops.env"}}
		}, replace(func(string) error { return nil }), "berm's key is missing: KEY"},
		{"a second key that an app uses", func(c *config.Config) {
			c.AgeKeys["offsite"] = "/nonexistent/offsite.key"
			c.Sources["webapp"] = config.Source{File: "webapp.sops.env", AgeKey: "offsite"}
			c.Sources["other"] = config.Source{File: "other.sops.env"}
		}, nil, "berm's key is missing: /nonexistent/offsite.key"},
		{"a second key that a listed container was served with, its labels silent", func(c *config.Config) {
			c.AgeKeys["offsite"] = "/nonexistent/offsite.key"
			c.Sources["annotated"] = config.Source{File: "annotated.sops.env", AgeKey: "offsite"}
			ledger := filepath.Join(filepath.Dir(filepath.Dir(c.AgeKeys["default"])), "ledger.json")
			body := `{"version":1,"containers":{"cid-webapp":{"service":"annotated","mechanism":"hook","sources":{"annotated":{"cipher_hash":"sha256:x"}}}}}`
			if err := os.WriteFile(ledger, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}, nil, "berm's key is missing: /nonexistent/offsite.key"},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			r := newHealthRig(t, "client", c.edit)
			if c.spoil != nil {
				r.until(t, "key in place", isHealthy)
				c.spoil(t, r)
			}
			want := "berm: unhealthy: " + strings.ReplaceAll(c.want, "KEY", r.key) + "\n"
			r.until(t, c.name, func(out string, err error) bool { return err != nil && out == want })
		})
	}

	good := map[string]func(*config.Config){
		"no source yet": func(c *config.Config) {
			c.Sources = nil
			c.AgeKeys = map[string]string{"default": "/nonexistent/default.key"}
		},
		"a missing key no source uses": func(c *config.Config) {
			c.AgeKeys["offsite"] = "/nonexistent/offsite.key"
		},
	}
	for name, edit := range good {
		t.Run(name, func(t *testing.T) {
			r := newHealthRig(t, "client", edit)
			r.until(t, name, isHealthy)
		})
	}

	// One berm.yml for two hosts, each with its own key: berm here does all its
	// work, so the other host's key is a remark and no alarm.
	for name, edit := range map[string]func(*config.Config){
		"another host's key": func(c *config.Config) {
			c.AgeKeys["offsite"] = "/nonexistent/offsite.key"
			c.Sources["other"] = config.Source{File: "other.sops.env", AgeKey: "offsite"}
		},
		"an unused source with a key berm.yml does not list": func(c *config.Config) {
			c.Sources["other"] = config.Source{File: "other.sops.env", AgeKey: "offsite"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newHealthRig(t, "client", edit)
			note := "berm: note: the age key \"offsite\" is missing or can't be read, and no container here needs it\n"
			r.until(t, name, func(out string, err error) bool { return isHealthy(out, err) && strings.HasSuffix(out, note) })
			// Never an alarm on the way there, and the words that send people to the
			// recovery steps never appear.
			for range 5 {
				time.Sleep(20 * time.Millisecond)
				if out, err := r.healthz(); err != nil || strings.Contains(out, "berm's key is missing") {
					t.Errorf("healthz = %q (err %v), want healthy", out, err)
				}
			}
			if n := strings.Count(r.logs.String(), "no container here needs it"); n != 1 {
				t.Errorf("the log has the note %d times, want once", n)
			}
		})
	}
}

// TestHealthzSaysWhyRuntimeIsUnreachable pins that a berm that cannot list its
// containers says so and with which error, where it used to say only that there is
// no heartbeat, and that a listing that fails now and then is no alarm.
func TestHealthzSaysWhyRuntimeIsUnreachable(t *testing.T) {
	dir := t.TempDir()
	beat := filepath.Join(dir, "heartbeat")
	rt := runtimetest.New()
	rt.Faults.List = errors.New("runtime/docker: list containers: cannot connect\nto unix:///var/run/docker.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	cfg := &config.Config{}
	go func() {
		done <- daemon.Run(ctx, daemon.Config{
			Runtime: rt, Berm: cfg, Opener: keyedOpener{},
			SocketPath: filepath.Join(dir, "berm.sock"), LedgerPath: filepath.Join(dir, "ledger.json"),
			HeartbeatPath: beat, ReconcileInterval: 20 * time.Millisecond,
		})
	}()
	defer func() { cancel(); <-done }()
	r := &healthRig{beat: beat}
	out := r.until(t, "runtime unreachable", func(out string, err error) bool {
		return err != nil && strings.Contains(out, "cannot connect to unix:///var/run/docker.sock")
	})
	if strings.Count(out, "\n") != 1 || !strings.HasPrefix(out, "berm: unhealthy: berm can't see your containers") {
		t.Errorf("output = %q, want one line that says what is wrong", out)
	}

	// The beat of an earlier good pass still counts until it is stale.
	if err := daemon.WriteHeartbeat(beat, time.Now()); err != nil {
		t.Fatal(err)
	}
	if out, err := r.healthz(); err != nil {
		t.Errorf("one failed listing after a good pass is unhealthy at once: %q", out)
	}
}

// --- the shipped compose files ----------------------------------------------

// composeService is the part of a compose service that healthz depends on.
type composeService struct {
	Image       string            `yaml:"image"`
	Command     []string          `yaml:"command"`
	ReadOnly    bool              `yaml:"read_only"`
	Tmpfs       []string          `yaml:"tmpfs"`
	Volumes     []string          `yaml:"volumes"`
	Environment map[string]string `yaml:"environment"`
	Healthcheck struct {
		Test        []string `yaml:"test"`
		Interval    string   `yaml:"interval"`
		Timeout     string   `yaml:"timeout"`
		Retries     int      `yaml:"retries"`
		StartPeriod string   `yaml:"start_period"`
	} `yaml:"healthcheck"`
}

// under reports whether path is dir or inside it.
func under(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// healthProblems says why `berm healthz` could not be believed in a container
// made from this compose service: what healthz and the daemon expect of it, read
// from their own constants, against what the file gives.
func healthProblems(s composeService, heartbeat, keyPath string) []string {
	var out []string
	mounted := func(path string) (found, writable bool) {
		if under(path, "/dev/shm") {
			found, writable = true, true
		}
		for _, d := range s.Tmpfs {
			if dir, _, _ := strings.Cut(d, ":"); under(path, dir) {
				found, writable = true, true
			}
		}
		for _, v := range s.Volumes {
			p := strings.Split(v, ":")
			if len(p) > 1 && under(path, p[1]) {
				found, writable = true, len(p) < 3 || !slices.Contains(strings.Split(p[2], ","), "ro")
			}
		}
		return found, writable
	}

	if found, writable := mounted(heartbeat); (s.ReadOnly || found) && !writable {
		out = append(out, "berm can't write its heartbeat at "+heartbeat)
	}

	rt, sock := s.Environment["BERM_RUNTIME"], s.Environment["BERM_SOCKET"]
	if sock == "" {
		sock = daemon.DefaultDockerSocket
		if rt == "podman" {
			sock = daemon.DefaultPodmanSocket
		}
	}
	if found, _ := mounted(sock); !found {
		out = append(out, "berm looks for the runtime at "+sock+", which is not mounted")
	}

	if found, _ := mounted(keyPath); !found {
		out = append(out, "berm.example.yml puts the key at "+keyPath+", which is not mounted")
	}

	h := s.Healthcheck
	if !slices.Equal(h.Test, []string{"CMD", "berm", "healthz"}) {
		out = append(out, fmt.Sprintf("the healthcheck is %q", h.Test))
		return out
	}
	limit, err1 := time.ParseDuration(h.Timeout)
	every, err2 := time.ParseDuration(h.Interval)
	start, err3 := time.ParseDuration(h.StartPeriod)
	if err1 != nil || err2 != nil || err3 != nil || limit <= 0 || every <= 0 || h.Retries < 1 {
		out = append(out, "the healthcheck lacks an interval, timeout, start_period or retries")
	} else if start < daemon.DefaultHeartbeatStaleAfter {
		out = append(out, "start_period is shorter than berm may take for its first pass")
	}
	return out
}

func shippedDaemons(t *testing.T) map[string]composeService {
	t.Helper()
	files, err := filepath.Glob("../../deploy/*/*compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]composeService{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			Services map[string]composeService `yaml:"services"`
		}
		if err := yaml.Unmarshal(b, &c); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, s := range c.Services {
			if len(s.Command) > 0 && s.Command[0] == "daemon" {
				out[filepath.Base(filepath.Dir(f))] = s
			}
		}
	}
	for _, mode := range []string{"client", "hook", "volume"} {
		if _, ok := out[mode]; !ok {
			t.Fatalf("no compose file with a berm daemon under deploy/%s (found %d files)", mode, len(files))
		}
	}
	return out
}

func exampleKeyPath(t *testing.T) string {
	t.Helper()
	cfg, err := config.Load("../../berm.example.yml")
	if err != nil {
		t.Fatal(err)
	}
	return cfg.AgeKeys["default"]
}

// TestShippedComposeFilesFitHealthz keeps the compose files in deploy/ and what
// healthz needs from drifting apart: a place for the heartbeat, the socket of the
// runtime berm will ask, the key, and the healthcheck itself.
func TestShippedComposeFilesFitHealthz(t *testing.T) {
	key := exampleKeyPath(t)
	for mode, s := range shippedDaemons(t) {
		for _, p := range healthProblems(s, daemon.DefaultHeartbeatPath, key) {
			t.Errorf("deploy/%s: %s", mode, p)
		}
	}
}

// writableSocketMounts lists the lines, in a compose file or a page with one in it,
// that mount the volume with berm's socket writable. The berm service itself needs
// that one, so it is left out: in a page every yaml block is read like a file.
func writableSocketMounts(t *testing.T, text string, page bool) (apps int, writable []string) {
	t.Helper()
	blocks := []string{text}
	if page {
		blocks = nil
		for i, b := range strings.Split(text, "```") {
			if y, ok := strings.CutPrefix(b, "yaml\n"); ok && i%2 == 1 {
				blocks = append(blocks, y)
			}
		}
	}
	for _, b := range blocks {
		var doc map[string]yaml.Node
		if err := yaml.Unmarshal([]byte(b), &doc); err != nil {
			continue // not a map, so no service
		}
		services := map[string]yaml.Node{}
		if n, ok := doc["services"]; ok {
			if err := n.Decode(&services); err != nil {
				t.Fatal(err)
			}
		} else {
			services = doc // a page shows a service on its own
		}
		for name, n := range services {
			if name == "berm" || n.Kind != yaml.MappingNode {
				continue
			}
			var s struct {
				Volumes []string `yaml:"volumes"`
			}
			if err := n.Decode(&s); err != nil {
				t.Errorf("can't read the volumes of %s: %v", name, err)
			}
			for _, v := range s.Volumes {
				p := strings.Split(v, ":")
				if p[0] != "berm-sock" {
					continue
				}
				apps++
				if len(p) < 3 || !slices.Contains(strings.Split(p[2], ","), "ro") {
					writable = append(writable, name+": "+v)
				}
			}
		}
	}
	return apps, writable
}

// TestAppsMountTheSocketReadOnly pins that every shipped compose file and every
// example in the docs gives an app the folder with berm's socket read-only.
func TestAppsMountTheSocketReadOnly(t *testing.T) {
	var files []string
	for _, p := range []string{"../../deploy/*/*.yml", "../../docs/*.md", "../../*.md", "../../deploy/*.md", "../../deploy/*/*.md"} {
		f, err := filepath.Glob(p)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f...)
	}
	found := map[string]int{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		apps, writable := writableSocketMounts(t, string(b), strings.HasSuffix(f, ".md"))
		found[strings.TrimPrefix(f, "../../")] = apps
		if len(writable) > 0 {
			t.Errorf("%s mounts berm's socket folder writable in %q", f, writable)
		}
	}
	if _, w := writableSocketMounts(t, "```yaml\n  app:\n    volumes:\n      - berm-sock:/run/berm-sock\n```\n", true); len(w) != 1 {
		t.Errorf("a writable mount in a page gives %q, want one", w)
	}
	for _, f := range []string{"deploy/client/docker-compose.yml", "docs/OPERATIONS.md"} {
		if found[f] == 0 {
			t.Errorf("%s has no app that mounts berm's socket, so this test looked at nothing there", f)
		}
	}
}

// TestComposeCheckCatchesDrift breaks each shipped file the way it has been, or
// could be, wrong and expects the check above to say so.
func TestComposeCheckCatchesDrift(t *testing.T) {
	key := exampleKeyPath(t)
	cases := []struct {
		name, mode, heartbeat string
		spoil                 func(*composeService)
		want                  string
	}{
		{"a heartbeat that needs a mount of its own", "client", "/run/berm-health/heartbeat", nil, "can't write its heartbeat"},
		{"podman without BERM_RUNTIME", "hook", "", func(s *composeService) { s.Environment = map[string]string{} }, "/var/run/docker.sock, which is not mounted"},
		{"podman's name with docker's socket", "volume", "", func(s *composeService) { s.Environment = map[string]string{"BERM_RUNTIME": "podman"} }, "/run/podman/podman.sock, which is not mounted"},
		{"no healthcheck", "volume", "", func(s *composeService) { s.Healthcheck.Test = nil }, "the healthcheck is"},
		{"a healthcheck that needs a shell", "client", "", func(s *composeService) { s.Healthcheck.Test = []string{"CMD-SHELL", "berm healthz"} }, "the healthcheck is"},
		{"no start_period", "client", "", func(s *composeService) { s.Healthcheck.StartPeriod = "" }, "lacks an interval"},
		{"a start_period that is too short", "client", "", func(s *composeService) { s.Healthcheck.StartPeriod = "2s" }, "start_period is shorter"},
		{"the key not mounted", "hook", "", func(s *composeService) { s.Volumes = s.Volumes[:1] }, "puts the key at"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := shippedDaemons(t)[c.mode]
			if c.spoil != nil {
				c.spoil(&s)
			}
			hb := c.heartbeat
			if hb == "" {
				hb = daemon.DefaultHeartbeatPath
			}
			if got := strings.Join(healthProblems(s, hb, key), "; "); !strings.Contains(got, c.want) {
				t.Errorf("problems = %q, want %q among them", got, c.want)
			}
		})
	}
}
