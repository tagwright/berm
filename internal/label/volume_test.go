// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package label

import "testing"

// TestParseRejectsVolumeNameOutsideTheVolumeRoot covers berm.volume, which the
// daemon joins under its volume mount root. A name that is empty, is "." or
// "..", or holds a "/" would place the write somewhere other than one named
// volume directly under that root, so it is a malformed label under either
// prefix.
func TestParseRejectsVolumeNameOutsideTheVolumeRoot(t *testing.T) {
	bad := []string{"", ".", "..", "../escape", "a/b", "/abs", "x/../../escape", "a/", "../"}
	for _, prefix := range []string{PrimaryPrefix, AliasPrefix} {
		for _, v := range bad {
			_, err := Parse(map[string]string{prefix + "enable": "true", prefix + "volume": v})
			le, ok := AsError(err)
			if !ok {
				t.Errorf("%svolume=%q parsed without error (err %v)", prefix, v, err)
				continue
			}
			if le.Class != ClassMalformed {
				t.Errorf("%svolume=%q class = %s, want malformed", prefix, v, le.Class)
			}
		}
	}
}

// TestParseAcceptsVolumeNameInsideTheVolumeRoot keeps names that are one path
// component under the root, dots included, legal.
func TestParseAcceptsVolumeNameInsideTheVolumeRoot(t *testing.T) {
	for _, v := range []string{"berm-example-app", "a..b", "vol.1", "..hidden", "x.."} {
		spec, err := Parse(map[string]string{"berm.enable": "true", "berm.volume": v})
		if err != nil {
			t.Errorf("berm.volume=%q refused: %v", v, err)
			continue
		}
		if spec.Volume != v {
			t.Errorf("berm.volume=%q parsed to %q", v, spec.Volume)
		}
	}
}
