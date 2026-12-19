// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package spellgate

import (
	"strings"
	"testing"
)

// upper is a stand-in restore that changes its input.
func upper(calls *int) func(string) string {
	return func(s string) string {
		*calls++
		return strings.ToUpper(s)
	}
}

func TestFinishModes(t *testing.T) {
	cases := []struct {
		mode      Mode
		certified bool
		want      string
		calls     int
	}{
		{Normal, false, "SELECT A", 1},
		{Normal, true, "select a", btoi(shadowCheck)},
		{ForceRestore, false, "SELECT A", 1},
		{ForceRestore, true, "SELECT A", 1},
		{SkipRestore, false, "select a", 0},
		{SkipRestore, true, "select a", 0},
	}
	for _, c := range cases {
		t.Run(c.mode.String(), func(t *testing.T) {
			defer Set(c.mode)()
			if got := Current(); got != c.mode {
				t.Fatalf("Current() = %v, want %v", got, c.mode)
			}
			calls := 0
			got := func() (got string) {
				if shadowCheck && c.mode == Normal && c.certified {
					// The restore changes the output: the shadow check panics.
					defer func() {
						if r := recover(); r == nil {
							t.Errorf("certified output changed by the restore did not panic")
						}
						got = c.want
					}()
				}
				return Finish("select a", c.certified, upper(&calls))
			}()
			if got != c.want || calls != c.calls {
				t.Errorf("Finish(certified=%v) = %q with %d restore call(s), want %q with %d", c.certified, got, calls, c.want, c.calls)
			}
		})
	}
	if Current() != Normal {
		t.Fatalf("Set's restore left mode %v, want Normal", Current())
	}
}

// TestFinishCertifiedIdentityRestore checks that a certified call whose
// output the restore would not change returns it in every build, the shadow
// check included.
func TestFinishCertifiedIdentityRestore(t *testing.T) {
	calls := 0
	identity := func(s string) string { calls++; return s }
	if got := Finish("SELECT a", true, identity); got != "SELECT a" {
		t.Fatalf("Finish = %q", got)
	}
	if calls != btoi(shadowCheck) {
		t.Fatalf("restore called %d times, want %d (shadowCheck=%v)", calls, btoi(shadowCheck), shadowCheck)
	}
}

func TestCountCertified(t *testing.T) {
	identity := func(s string) string { return s }
	calls, certified := CountCertified(func() {
		Finish("a", true, identity)
		Finish("b", false, identity)
		Finish("c", true, identity)
	})
	if calls != 3 || certified != 2 {
		t.Fatalf("CountCertified = %d calls, %d certified; want 3, 2", calls, certified)
	}
	if state.Load() != 0 {
		t.Fatalf("counting left on: state %#x", state.Load())
	}
	// Counting keeps the mode, and the mode keeps counting.
	defer Set(SkipRestore)()
	calls, certified = CountCertified(func() {
		if got := Finish("x", false, strings.ToUpper); got != "x" {
			t.Errorf("SkipRestore while counting = %q", got)
		}
	})
	if calls != 1 || certified != 0 {
		t.Fatalf("CountCertified = %d calls, %d certified; want 1, 0", calls, certified)
	}
	if Current() != SkipRestore {
		t.Fatalf("counting changed the mode to %v", Current())
	}
}

func TestSetRejectsInvalidMode(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Set(invalid) did not panic")
		}
	}()
	Set(SkipRestore + 1)
}

func TestModeString(t *testing.T) {
	for m, want := range map[Mode]string{Normal: "Normal", ForceRestore: "ForceRestore", SkipRestore: "SkipRestore", 7: "Mode(invalid)"} {
		if got := m.String(); got != want {
			t.Errorf("Mode(%d).String() = %q, want %q", m, got, want)
		}
	}
}

// TestFinishDoesNotAllocate pins the hot path: Finish adds no allocation
// to a format call, certified or not.
func TestFinishDoesNotAllocate(t *testing.T) {
	out := "SELECT a FROM t"
	identity := func(s string) string { return s }
	if n := testing.AllocsPerRun(100, func() {
		_ = Finish(out, false, identity)
		_ = Finish(out, true, identity)
	}); n != 0 {
		t.Fatalf("Finish allocates %v times per call pair", n)
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
