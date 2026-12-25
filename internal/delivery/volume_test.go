// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package delivery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tagwright/berm/internal/backend"
)

// fullVolumePlan is a files-only plan (no env, as volume mode requires): a
// dotenv-key file with a pointer, a binary whole file, and a dotenv render.
// Every path lives under the /run/berm volume root.
func fullVolumePlan() Plan {
	return Plan{
		Container: "vol123",
		Service:   "webapp",
		Mechanism: MechVolume,
		Files: []FileTarget{
			{Name: "pgpass", Source: "webapp", Format: backend.FormatDotenv, Key: "DB_PASSWORD",
				Path: "/run/berm/pgpass", Owner: "1000:1000", Mode: "0400", PointerVar: "DB_PASSWORD_FILE"},
			{Name: "tls", Source: "webapp-tls", Format: backend.FormatBinary, Whole: true,
				Path: "/run/berm/tls/server.key", Owner: "1000:1000", Mode: "0440"},
		},
		Renders: []RenderTarget{
			{Kind: RenderDotenv, Source: "webapp", Path: "/run/berm/all.env", Owner: "0:0", Mode: "0400"},
		},
	}
}

// manifestPathIn returns the daemon-side manifest path for a volume mounted at
// mountPath, mirroring rebaseIntoVolume of DefaultManifestPath.
func manifestPathIn(mountPath string) string {
	return filepath.Join(mountPath, "manifest")
}

func TestApplyVolumeWritesFilesAndManifestLast(t *testing.T) {
	dir, req := tmpfsTestDir(t)
	manPath := manifestPathIn(dir)

	// Ready signal is false before delivery: no manifest yet.
	if ready, err := ManifestReady(manPath); err != nil || ready {
		t.Fatalf("ManifestReady before apply = (%v, %v), want (false, nil)", ready, err)
	}

	plan := fullVolumePlan()
	if err := applyVolume(context.Background(), plan, testFixture(), dir, time.Unix(1_700_000_000, 0), req); err != nil {
		t.Fatalf("applyVolume: %v", err)
	}

	// Each delivered file lands rebased under the volume mount, byte-correct.
	want := map[string][]byte{
		"pgpass":         []byte("p=ss w0rd!"),
		"tls/server.key": {0x00, 0x01, 0xff, 0xfe, 'K', 'E', 'Y', '\n', 0x80},
		"all.env":        []byte("DB_PASSWORD=p=ss w0rd!\nAPI_URL=https://api.example/x?a=b&c=d\nSPECIAL=a#b$c%d\n"),
	}
	for rel, exp := range want {
		got, err := os.ReadFile(filepath.Join(dir, rel))
		if err != nil {
			t.Fatalf("read %q: %v", rel, err)
		}
		if !bytes.Equal(got, exp) {
			t.Errorf("file %q = %q, want %q", rel, got, exp)
		}
	}

	// Manifest present and parseable: the ready signal has flipped.
	if ready, err := ManifestReady(manPath); err != nil || !ready {
		t.Fatalf("ManifestReady after apply = (%v, %v), want (true, nil)", ready, err)
	}

	// Manifest carries NO secret value, but records the pointer and ciphertext
	// hashes.
	manData, err := os.ReadFile(manPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	assertNoLeak(t, "volume manifest", manData)
	for _, want := range []string{"DB_PASSWORD_FILE", "sha256:1111", "sha256:2222", "/run/berm/pgpass"} {
		if !bytes.Contains(manData, []byte(want)) {
			t.Errorf("manifest missing %q:\n%s", want, manData)
		}
	}
}

// TestApplyVolumeManifestNotWrittenOnFileFailure proves the manifest is written
// LAST: if a file delivery fails, the manifest never appears and the ready
// signal never flips, so a waiter does not release over a partial delivery.
func TestApplyVolumeManifestNotWrittenOnFileFailure(t *testing.T) {
	dir, req := tmpfsTestDir(t)
	manPath := manifestPathIn(dir)

	plan := fullVolumePlan()
	// Point one file at a source the opener does not know, so its write fails
	// after any earlier files may have landed.
	plan.Files[1].Source = "nonexistent-source"

	err := applyVolume(context.Background(), plan, testFixture(), dir, time.Unix(1_700_000_000, 0), req)
	if err == nil {
		t.Fatal("expected an error when a file source is missing")
	}
	if ready, rerr := ManifestReady(manPath); rerr != nil || ready {
		t.Fatalf("ready signal must stay false on a failed delivery, got (%v, %v)", ready, rerr)
	}
}

// TestApplyVolumeRefusesEnv proves env is impossible in volume mode.
func TestApplyVolumeRefusesEnv(t *testing.T) {
	dir, req := tmpfsTestDir(t)
	plan := fullVolumePlan()
	plan.Env = []EnvTarget{{Var: "X", Source: "webapp", Key: "DB_PASSWORD"}}
	err := applyVolume(context.Background(), plan, testFixture(), dir, time.Now(), req)
	if !errors.Is(err, ErrEnvUnsupported) {
		t.Fatalf("applyVolume with env = %v, want ErrEnvUnsupported", err)
	}
}

// TestApplyVolumeRefusesPathOutsideVolume proves a file whose path is not under
// the shared volume root is refused rather than written somewhere the container
// cannot see.
func TestApplyVolumeRefusesPathOutsideVolume(t *testing.T) {
	dir, req := tmpfsTestDir(t)
	plan := fullVolumePlan()
	plan.Files = []FileTarget{
		{Name: "escape", Source: "webapp", Format: backend.FormatDotenv, Key: "DB_PASSWORD",
			Path: "/etc/secret", Owner: "0:0", Mode: "0400"},
	}
	plan.Renders = nil
	if err := applyVolume(context.Background(), plan, testFixture(), dir, time.Now(), req); err == nil {
		t.Fatal("expected a refusal for a path outside the volume root")
	}
}

// TestManifestReadyOnCorruptManifest proves a present-but-unparseable manifest
// surfaces as an error, not a false ready.
func TestManifestReadyOnCorruptManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest")
	if err := os.WriteFile(path, []byte("{ this is not json"), 0o444); err != nil {
		t.Fatal(err)
	}
	ready, err := ManifestReady(path)
	if ready {
		t.Error("a corrupt manifest must not read as ready")
	}
	if err == nil {
		t.Error("a corrupt manifest must surface an error")
	}
}

// envdirPlan writes one file per key into a folder of the volume.
func envdirPlan() Plan {
	return Plan{
		Container: "vol123", Service: "webapp", Mechanism: MechVolume,
		Renders: []RenderTarget{{Kind: RenderEnvdir, Source: "webapp", Path: "/run/berm/env", Owner: "1000:1000", Mode: "0400"}},
	}
}

// TestApplyVolumeStaysInVolume pins that an app, which can write in its volume,
// cannot turn a folder there into a link and have berm write through it. berm sees
// every app's volume, so the secret would land in another app's, over its file.
func TestApplyVolumeStaysInVolume(t *testing.T) {
	for name, c := range map[string]struct {
		plan   Plan
		folder string // turned into a link
		theirs string // the file a write through the link would replace
		target func(vol, other string) string
	}{
		"file, absolute":   {fullVolumePlan(), "tls", "server.key", func(_, other string) string { return other }},
		"file, climbing":   {fullVolumePlan(), "tls", "server.key", func(_, _ string) string { return "../other" }},
		"file, magic":      {fullVolumePlan(), "tls", "server.key", func(_, other string) string { return "/proc/self/root" + other }},
		"envdir, absolute": {envdirPlan(), "env", "DB_PASSWORD", func(_, other string) string { return other }},
		"envdir, climbing": {envdirPlan(), "env", "DB_PASSWORD", func(_, _ string) string { return "../other" }},
	} {
		t.Run(name, func(t *testing.T) {
			dir, req := tmpfsTestDir(t)
			vol, other := filepath.Join(dir, "vol"), filepath.Join(dir, "other")
			for _, d := range []string{vol, other} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			theirs := filepath.Join(other, c.theirs)
			if err := os.WriteFile(theirs, []byte("theirs"), 0o400); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(c.target(vol, other), filepath.Join(vol, c.folder)); err != nil {
				t.Fatal(err)
			}
			if err := applyVolume(context.Background(), c.plan, testFixture(), vol, time.Unix(1_700_000_000, 0), req); err == nil {
				t.Error("a link out of the volume was accepted")
			}
			if got, err := os.ReadFile(theirs); err != nil || string(got) != "theirs" {
				t.Errorf("the other app's file is now %q (err %v)", got, err)
			}
			if left, _ := os.ReadDir(other); len(left) != 1 {
				t.Errorf("berm wrote in the other app's volume: %v", left)
			}
			if ready, _ := ManifestReady(manifestPathIn(vol)); ready {
				t.Error("the ready signal is there after a failed delivery")
			}
		})
	}
	// A link that stays in the volume is the app's own business.
	vol, req := tmpfsTestDir(t)
	if err := os.Mkdir(filepath.Join(vol, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(vol, "tls")); err != nil {
		t.Fatal(err)
	}
	if err := applyVolume(context.Background(), fullVolumePlan(), testFixture(), vol, time.Unix(1_700_000_000, 0), req); err != nil {
		t.Fatalf("a link inside the volume: %v", err)
	}
	if _, err := os.Stat(filepath.Join(vol, "real", "server.key")); err != nil {
		t.Errorf("not written through the link inside the volume: %v", err)
	}
}

// TestApplyVolumeHoldsAgainstASwap pins that the app gains nothing by swapping the
// folder for a link while berm writes.
func TestApplyVolumeHoldsAgainstASwap(t *testing.T) {
	dir, req := tmpfsTestDir(t)
	vol, other := filepath.Join(dir, "vol"), filepath.Join(dir, "other")
	folder, spare := filepath.Join(vol, "env"), filepath.Join(vol, "spare")
	for _, d := range []string{folder, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(other, spare); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				_ = unix.Renameat2(unix.AT_FDCWD, folder, unix.AT_FDCWD, spare, unix.RENAME_EXCHANGE)
			}
		}
	}()
	written, refused := 0, 0
	for range 1000 {
		if err := applyVolume(context.Background(), envdirPlan(), testFixture(), vol, time.Unix(1_700_000_000, 0), req); err == nil {
			written++
		} else {
			refused++
		}
	}
	close(stop)
	<-done
	if left, _ := os.ReadDir(other); len(left) > 0 {
		t.Errorf("a secret reached the other app's volume: %v", left)
	}
	if written == 0 || refused == 0 {
		t.Errorf("%d written and %d refused, so the swap was never met", written, refused)
	}
}

// TestApplyVolumeNeedsTheMount pins that berm does not make the folder of a volume
// that is not mounted. The secret would land in berm's own memory, or fail there,
// and the volume would count as mounted from then on.
func TestApplyVolumeNeedsTheMount(t *testing.T) {
	dir, req := tmpfsTestDir(t)
	vol := filepath.Join(dir, "vol")
	if err := applyVolume(context.Background(), fullVolumePlan(), testFixture(), vol, time.Unix(1_700_000_000, 0), req); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a volume that is not mounted: %v, want not found", err)
	}
	if _, err := os.Stat(vol); err == nil {
		t.Error("berm made the folder")
	}
}

// TestReadManifestTakesOnlyAManifest pins that what an app puts in the manifest's
// place is neither followed nor read without end.
func TestReadManifestTakesOnlyAManifest(t *testing.T) {
	const good = `{"version":1}`
	dir := t.TempDir()
	file := func(name, body string, size int64) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if size > 0 {
			if err := os.Truncate(p, size); err != nil {
				t.Fatal(err)
			}
		}
		return p
	}
	real := file("real", good, 0)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadManifest(real); err != nil {
		t.Errorf("a manifest was refused: %v", err)
	}
	for what, p := range map[string]string{
		"a link to a manifest": link,
		"a file of 1 TB":       file("big", good, 1<<40),
		"a folder":             dir,
	} {
		if _, err := ReadManifest(p); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v, want a refusal", what, err)
		}
	}
}
