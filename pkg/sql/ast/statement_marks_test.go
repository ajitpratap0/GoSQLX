// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "testing"

func TestStatementMarks(t *testing.T) {
	var m StatementMarks
	if m.Any() || m.Has(0) || m.Has(-1) {
		t.Fatal("zero value must be empty")
	}
	marked := []int{0, 5, 63, 64, 130}
	for _, i := range marked {
		m.Mark(i)
	}
	m.Mark(-3) // ignored
	if !m.Any() {
		t.Fatal("Any() = false after Mark")
	}
	want := map[int]bool{}
	for _, i := range marked {
		want[i] = true
	}
	for i := -1; i < 200; i++ {
		if got := m.Has(i); got != want[i] {
			t.Errorf("Has(%d) = %v, want %v", i, got, want[i])
		}
	}
	var nilMarks *StatementMarks
	if nilMarks.Has(0) || nilMarks.Any() {
		t.Error("nil marks must be empty")
	}
	if allocs := testing.AllocsPerRun(100, func() {
		var s StatementMarks
		s.Mark(10)
		s.Mark(63)
	}); allocs != 0 {
		t.Errorf("marking below 64 allocates %v times", allocs)
	}
}
