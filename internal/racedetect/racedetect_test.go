// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package racedetect

import "testing"

func TestKeep(t *testing.T) {
	kept := 0
	for i := 0; i < 100; i++ {
		if Keep(i, 4) {
			kept++
		}
	}
	want := 100
	if Enabled {
		want = 25
	}
	if kept != want {
		t.Errorf("Keep kept %d of 100 with stride 4, want %d (race %v)", kept, want, Enabled)
	}
	if !Keep(0, 4) || !Keep(7, 1) || !Keep(7, 0) {
		t.Error("input 0 and strides <= 1 are always kept")
	}
}
