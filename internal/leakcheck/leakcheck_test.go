// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package leakcheck

import (
	"strconv"
	"strings"
	"testing"
)

// leakForever starts a goroutine blocked on a channel nothing else can
// reach, the kind of leak the goroutineleak profile reports.
//
//go:noinline
func leakForever() {
	ch := make(chan struct{})
	go func() { <-ch }()
}

func TestFind_ReportsLeakedGoroutine(t *testing.T) {
	// A prefix that only this test's leak matches, so the check does not
	// depend on what else the process has leaked. Leaks persist, so with
	// -count=N earlier runs' goroutines are already reported: compare counts.
	const prefix = Module + "internal/leakcheck.leakForever"
	before := leakedCount(t, prefix)

	leakForever()

	// The goroutine may not have reached its receive yet; the profile only
	// reports blocked goroutines, so retry a few GC cycles.
	var after int
	for range 50 {
		if after = leakedCount(t, prefix); after > before {
			break
		}
	}
	if after != before+1 {
		t.Fatalf("leaked goroutines matching %q: %d before, %d after; want one more", prefix, before, after)
	}
}

// leakedCount sums the goroutine counts of the records Find returns.
func leakedCount(t *testing.T, prefix string) int {
	t.Helper()
	leaks, err := Find(prefix)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, rec := range leaks {
		countField, _, _ := strings.Cut(rec, " ")
		n, err := strconv.Atoi(countField)
		if err != nil {
			t.Fatalf("record %q has no count: %v", rec, err)
		}
		if !strings.Contains(rec, "leakForever") {
			t.Fatalf("record %q does not name leakForever", rec)
		}
		total += n
	}
	return total
}

func TestFind_IgnoresOtherModules(t *testing.T) {
	leaks, err := Find("example.invalid/no-such-module")
	if err != nil {
		t.Fatal(err)
	}
	if len(leaks) != 0 {
		t.Fatalf("Find for an unused prefix = %q, want none", leaks)
	}
}

func TestRecords(t *testing.T) {
	const profile = "goroutineleak profile: total 3\n" +
		"2 @ 0x1 0x2\n" +
		"#\t0x1\tgithub.com/ajitpratap0/GoSQLX/pkg/mcp.(*Server).run+0x10\t/x/server.go:10\n" +
		"#\t0x2\truntime.goexit+0x4\t/r/asm.s:1\n" +
		"\n" +
		"1 @ 0x3\n" +
		"#\t0x3\texample.com/other.f+0x1\t/o/f.go:3\n" +
		"\n"
	recs := records(profile)
	if len(recs) != 2 {
		t.Fatalf("records = %q, want 2", recs)
	}
	if !matches(recs[0], []string{Module}) {
		t.Errorf("record %q should match %q", recs[0], Module)
	}
	if matches(recs[1], []string{Module}) {
		t.Errorf("record %q should not match %q", recs[1], Module)
	}
}
