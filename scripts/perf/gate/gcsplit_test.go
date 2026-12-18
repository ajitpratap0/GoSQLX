// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGCSplitMemoryLimit pins the GOMEMLIMIT of the GC split mode (ab.sh -M):
// 1GiB by default, PERF_GCSPLIT_GOMEMLIMIT over that, PERF_GOMEMLIMIT over
// both.
func TestGCSplitMemoryLimit(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"default", []string{"PERF_GOMEMLIMIT=", "PERF_GCSPLIT_GOMEMLIMIT="}, "1GiB\n"},
		{"split override", []string{"PERF_GOMEMLIMIT=", "PERF_GCSPLIT_GOMEMLIMIT=512MiB"}, "512MiB\n"},
		{"global override", []string{"PERF_GOMEMLIMIT=2GiB", "PERF_GCSPLIT_GOMEMLIMIT=512MiB"}, "2GiB\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := bashLib(t, tc.env, "perf_gcsplit_gomemlimit"); got != tc.want {
				t.Errorf("perf_gcsplit_gomemlimit = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestGCSplitTable checks the medians, deltas and GC cost per op that
// perf_gc_split_table derives from the four raw benchmark files.
func TestGCSplitTable(t *testing.T) {
	dir := t.TempDir()
	const hdr = "goos: linux\npkg: github.com/ajitpratap0/GoSQLX/pkg/sql/parser\n"
	files := map[string]string{
		"on-base": hdr + "BenchmarkPerformanceBaseline/SimpleSelect 100 400.0 ns/op 10 B/op 1 allocs/op\n" +
			"BenchmarkPerformanceBaseline/SimpleSelect 100 410.0 ns/op\nBenchmarkPerformanceBaseline/SimpleSelect 100 390.0 ns/op\n" +
			"suite-line: 1\nBenchmarkPerformanceBaseline/CTE-4 100 1000 ns/op\n",
		"on-head":  hdr + "BenchmarkPerformanceBaseline/SimpleSelect 100 380.0 ns/op\nBenchmarkPerformanceBaseline/SimpleSelect 100 370.0 ns/op\n",
		"off-base": hdr + "BenchmarkPerformanceBaseline/SimpleSelect 100 260.0 ns/op\n",
		"off-head": hdr + "BenchmarkPerformanceBaseline/SimpleSelect 100 261.0 ns/op\n",
	}
	var args []string
	for _, n := range []string{"on-base", "on-head", "off-base", "off-head"} {
		p := filepath.Join(dir, n+".txt")
		if err := os.WriteFile(p, []byte(files[n]), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, `"`+p+`"`)
	}
	out := bashLib(t, nil, "perf_gc_split_table "+strings.Join(args, " "))
	for _, want := range []string{
		"| pkg/sql/parser BenchmarkPerformanceBaseline/SimpleSelect | 400.0 | 375.0 | -6.2% | 260.0 | 261.0 | +0.4% | 140.0 | 114.0 |",
		"| pkg/sql/parser BenchmarkPerformanceBaseline/CTE-4 | 1000.0 | - | - | - | - | - | - | - |",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("table lacks row\n%s\ngot:\n%s", want, out)
		}
	}
}
