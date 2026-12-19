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

package parser_test

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"runtime/metrics"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

// Heap that stays live from package initialisation is marked again by every
// GC cycle of every program that imports the parser. The parser's own
// benchmarks run a cycle every few thousand parses, so 10 KB of
// pointer-holding init heap costs about 1 ns per parse, yet it never shows
// in B/op or allocs/op. v1.19.0 lost 4-6% on the parse benchmarks this way
// (two eagerly built lookup tables, about 210 KB). This test keeps the
// resident heap of a process that imports the parser and gosqlx under a
// budget, so growth is a reviewed decision rather than a silent regression.
//
// The heap is measured in a fresh copy of the test binary, run with
// GOMAXPROCS=1 because the runtime allocates per-P structures on the heap.
// The figure therefore covers everything the test binary links: the parser,
// gosqlx and its dependencies (formatter, linter, transpiler, ...), the
// standard library and this package's test globals (a few KB). It is the
// same with -race, -cover and -short.
const (
	// initHeapScanBudget bounds /gc/scan/heap:bytes, the heap the GC must
	// scan, after start-up and a few parses. It is a tripwire for regressions
	// of the v1.19.0 kind (+210 KB), not a target, and it must hold on every
	// CI platform: the figure includes runtime and environment allocations
	// that differ by OS (on the same code, Go 1.27.5, windows/amd64 measures
	// about 30 KB more than darwin/arm64 and linux/amd64 about 24 KB more).
	// Measured on darwin/arm64: v1.19.0 486 KB; after the reserved-word and
	// DDL option tables were made lazy and pointer-free 264 KB; after the
	// utility, ALTER, DESCRIBE and quoting word maps became switches and the
	// transpiler's option tables lazy 185 KB. A program that imports only
	// the parser scans about 94 KB there (v1.18.2: 130 KB). The budget is the
	// 185 KB plus the platform spread, rounded up to 8 KiB with a step of
	// headroom. Lower it when init heap is removed; raise it only as a
	// reviewed decision.
	initHeapScanBudget = 224 << 10

	initHeapChildEnv = "GOSQLX_INIT_HEAP_CHILD"
	initHeapMarker   = "init-heap:"
)

func TestInitHeapBudget(t *testing.T) {
	if os.Getenv(initHeapChildEnv) == "1" {
		reportInitHeap(t)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locating the test binary: %v", err)
	}
	// exe is this test binary (os.Executable), not external input.
	// nosemgrep
	cmd := exec.Command(exe, "-test.run=^TestInitHeapBudget$", "-test.count=1", "-test.v") // #nosec G204 -- own test binary
	cmd.Env = append(os.Environ(),
		initHeapChildEnv+"=1",
		"GOMAXPROCS=1",
		// Record every allocation so the child can name the allocators.
		"GODEBUG=memprofilerate=1",
		"GOGC=100", "GOMEMLIMIT=off",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child process failed: %v\n%s", err, out)
	}
	var scan, live uint64
	found := false
	for line := range strings.Lines(string(out)) {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), initHeapMarker); ok {
			if _, err := fmt.Sscanf(rest, " scan=%d live=%d", &scan, &live); err != nil {
				t.Fatalf("parsing %q: %v", line, err)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("child process printed no %q line:\n%s", initHeapMarker, out)
	}
	t.Logf("resident heap after init: scan %d B, live %d B (budget: scan %d B)", scan, live, initHeapScanBudget)
	if scan > initHeapScanBudget {
		t.Errorf("GC-scanned heap after init is %d B, over the %d B budget. Build large lookup tables "+
			"lazily (sync.Once) and pointer-free, or raise the budget deliberately. Largest in-use "+
			"allocators:\n%s", scan, initHeapScanBudget, out)
	}
}

// reportInitHeap runs in the child: it parses a few statements (so state
// every parse builds is counted), collects garbage twice, and prints the
// heap metrics and the largest in-use allocation sites.
func reportInitHeap(t *testing.T) {
	for _, sql := range []string{
		"SELECT id, name FROM users WHERE id = 1",
		"WITH t AS (SELECT 1 AS x) SELECT x FROM t",
		"INSERT INTO t (a, b) VALUES (1, 'x')",
	} {
		if _, err := gosqlx.Parse(sql); err != nil {
			t.Fatalf("Parse(%q): %v", sql, err)
		}
	}
	runtime.GC()
	runtime.GC()
	samples := []metrics.Sample{{Name: "/gc/scan/heap:bytes"}, {Name: "/gc/heap/live:bytes"}}
	metrics.Read(samples)
	fmt.Printf("%s scan=%d live=%d\n", initHeapMarker, samples[0].Value.Uint64(), samples[1].Value.Uint64())
	printTopAllocators(20)
}

// printTopAllocators prints the n allocation sites with the most in-use
// bytes, each named by its innermost frame outside the runtime.
func printTopAllocators(n int) {
	var recs []runtime.MemProfileRecord
	for {
		k, ok := runtime.MemProfile(recs, true)
		if ok {
			recs = recs[:k]
			break
		}
		recs = make([]runtime.MemProfileRecord, k+64)
	}
	bySite := map[string]int64{}
	for i := range recs {
		r := &recs[i]
		if r.InUseBytes() == 0 {
			continue
		}
		site := "?"
		frames := runtime.CallersFrames(r.Stack())
		for {
			f, more := frames.Next()
			if !isRuntimeFrame(f.Function) || !more {
				site = fmt.Sprintf("%s %s:%d", f.Function, f.File, f.Line)
				break
			}
		}
		bySite[site] += r.InUseBytes()
	}
	sites := slices.SortedFunc(maps.Keys(bySite), func(a, b string) int {
		return cmp.Or(cmp.Compare(bySite[b], bySite[a]), strings.Compare(a, b))
	})
	for _, s := range sites[:min(n, len(sites))] {
		fmt.Printf("  %8d B  %s\n", bySite[s], s)
	}
}

// isRuntimeFrame reports whether fn belongs to the runtime or its internal
// packages (the allocator, maps, the scheduler), which never explain why
// memory is held.
func isRuntimeFrame(fn string) bool {
	return strings.HasPrefix(fn, "runtime.") || strings.HasPrefix(fn, "internal/runtime/")
}
