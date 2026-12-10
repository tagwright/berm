// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "berm.yml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestLoadRejectsBadConfig pins that a typo or a bad enum fails Load with a
// message naming the offending key, instead of being ignored.
func TestLoadRejectsBadConfig(t *testing.T) {
	cases := []struct {
		name string
		yml  string
		env  map[string]string
		want string
	}{
		{"unknown top-level key", "age_keys: {default: /k}\nsourcez: {}\n", nil, "sourcez"},
		{"unknown source key", "sources:\n  a:\n    file: a.sops.env\n    fromat: dotenv\n", nil, "fromat"},
		{"unknown defaults key", "defaults:\n  delivry: volume\n", nil, "delivry"},
		{"bad defaults.delivery", "defaults:\n  delivery: carrier-pigeon\n", nil, "defaults.delivery"},
		{"bad source format", "sources:\n  a:\n    file: a.sops.env\n    format: yaml\n", nil, "sources.a.format"},
		{"bad BERM_DEFAULT_DELIVERY", "sources: {}\n", map[string]string{"BERM_DEFAULT_DELIVERY": "volum"}, "BERM_DEFAULT_DELIVERY"},
		{"bad BERM_RUNTIME", "sources: {}\n", map[string]string{"BERM_RUNTIME": "containerd"}, "BERM_RUNTIME"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{"BERM_DEFAULT_DELIVERY", "BERM_RUNTIME"} {
				t.Setenv(k, "")
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			_, err := Load(writeCfg(t, tc.yml))
			if err == nil {
				t.Fatal("Load accepted a bad config")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not name %q", err, tc.want)
			}
		})
	}
}

// TestLoadAcceptsGoodConfig keeps the strict parse from rejecting valid input,
// including the shipped example and an empty file.
func TestLoadAcceptsGoodConfig(t *testing.T) {
	t.Setenv("BERM_DEFAULT_DELIVERY", "")
	t.Setenv("BERM_RUNTIME", "")
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for name, body := range map[string]string{
		"example":            read("../../berm.example.yml"),
		"integration":        read("../../test/integration/berm.yml"),
		"integration-podman": read("../../test/integration/berm-podman.yml"),
		"empty":              "",
		"enums":              "defaults:\n  delivery: hook\nsources:\n  a:\n    file: a\n    format: binary\n",
	} {
		if _, err := Load(writeCfg(t, body)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	t.Setenv("BERM_DEFAULT_DELIVERY", "volume")
	t.Setenv("BERM_RUNTIME", "podman")
	if _, err := Load(writeCfg(t, "sources: {}\n")); err != nil {
		t.Errorf("valid env enums: %v", err)
	}
}
