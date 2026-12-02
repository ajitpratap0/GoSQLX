package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func benchOutput(runs int, ns map[string]float64) []byte {
	var b strings.Builder
	for i := 0; i < runs; i++ {
		for _, c := range parseCases {
			fmt.Fprintf(&b, "BenchmarkPerformanceBaseline/%s-10   \t 4000000\t%8.1f ns/op\t 128 B/op\t 3 allocs/op\n", c.sub, ns[c.sub]+float64(i%3))
		}
	}
	return []byte(b.String())
}

var sampleNs = map[string]float64{"SimpleSelect": 270, "INSERT": 303, "CTE": 477, "WindowFunction": 465, "ComplexQuery": 918}

func TestParseMedians(t *testing.T) {
	medians, runs, err := parseMedians(benchOutput(5, sampleNs))
	if err != nil {
		t.Fatal(err)
	}
	if runs != 5 {
		t.Fatalf("runs = %d, want 5", runs)
	}
	// Samples are ns, ns+1, ns+2, ns, ns+1: median ns+1.
	for sub, ns := range sampleNs {
		if got, want := medians[sub], int(ns)+1; got != want {
			t.Errorf("%s median = %d, want %d", sub, got, want)
		}
	}
}

func TestParseMediansRequiresEveryCase(t *testing.T) {
	raw := strings.ReplaceAll(string(benchOutput(3, sampleNs)), "BenchmarkPerformanceBaseline/CTE-", "BenchmarkOther/CTE-")
	if _, _, err := parseMedians([]byte(raw)); err == nil || !strings.Contains(err.Error(), "CTE") {
		t.Fatalf("err = %v, want missing CTE", err)
	}
}

func TestParseMediansRejectsUnevenRuns(t *testing.T) {
	raw := string(benchOutput(3, sampleNs)) + "BenchmarkPerformanceBaseline/INSERT-10 \t 1\t 300.0 ns/op\n"
	if _, _, err := parseMedians([]byte(raw)); err == nil || !strings.Contains(err.Error(), "INSERT has 4 samples") {
		t.Fatalf("err = %v, want uneven INSERT run count", err)
	}
}

const siteFixture = `export const BENCH_ENV = {
  hardware: 'Old CPU',
  goVersion: 'Go 1.26',
  stage: 'parse stage',
  measuredOn: '2026-01-01',
  source: 'BenchmarkPerformanceBaseline, median of 20 runs, re-measured 2026-01-01',
} as const;

export const PARSE_BENCHMARKS: ParseBenchmark[] = [
  { name: 'Simple SELECT', query: 'SELECT id, name FROM users', nsPerOp: 363, ciBaselineNs: 800 },
  { name: 'INSERT', query: 'Simple INSERT statement', nsPerOp: 433, ciBaselineNs: 950 },
  { name: 'CTE', query: 'WITH clause', nsPerOp: 683, ciBaselineNs: 1400 },
  { name: 'Window Function', query: 'ROW_NUMBER() OVER (PARTITION BY ... ORDER BY ...)', nsPerOp: 648, ciBaselineNs: 1500 },
  { name: 'Complex Query', query: 'JOIN, WHERE, ORDER BY, LIMIT', nsPerOp: 1296, ciBaselineNs: 2900 },
];
`

var sampleMedians = map[string]int{"SimpleSelect": 271, "INSERT": 304, "CTE": 478, "WindowFunction": 466, "ComplexQuery": 919}

func TestRecordSite(t *testing.T) {
	got, err := recordSite(siteFixture, sampleMedians, 20, "Apple M4", "1.27", "v1.18.0", "2026-11-30")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"hardware: 'Apple M4'",
		"goVersion: 'Go 1.27'",
		"measuredOn: '2026-11-30'",
		"source: 'BenchmarkPerformanceBaseline, median of 20 runs at v1.18.0, measured 2026-11-30'",
		"{ name: 'Simple SELECT', query: 'SELECT id, name FROM users', nsPerOp: 271, ciBaselineNs: 800 }",
		"{ name: 'INSERT', query: 'Simple INSERT statement', nsPerOp: 304, ciBaselineNs: 950 }",
		"{ name: 'CTE', query: 'WITH clause', nsPerOp: 478, ciBaselineNs: 1400 }",
		"nsPerOp: 466, ciBaselineNs: 1500 }",
		"{ name: 'Complex Query', query: 'JOIN, WHERE, ORDER BY, LIMIT', nsPerOp: 919, ciBaselineNs: 2900 }",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q", want)
		}
	}
}

func TestRecordSiteFailsOnFormatChange(t *testing.T) {
	broken := strings.Replace(siteFixture, "{ name: 'CTE',", "{ label: 'CTE',", 1)
	if _, err := recordSite(broken, sampleMedians, 20, "Apple M4", "1.27", "v1.18.0", "2026-11-30"); err == nil || !strings.Contains(err.Error(), "CTE: expected exactly one match, found 0") {
		t.Fatalf("err = %v, want CTE match failure", err)
	}
}

const baselinesFixture = `{
  "version": "1.18.0",
  "updated": "2026-01-01",
  "baselines": {
    "SimpleSelect": {
      "ns_per_op": 800,
      "current_performance": "~363 ns/op on Apple M4 (median of 20 runs, re-measured 2026-01-01); ~467-918 ns/op typical on CI (range over 9 runs)",
      "note": "x"
    },
    "ComplexQuery": {
      "current_performance": "~1296 ns/op on Apple M4 (median of 20 runs, re-measured 2026-01-01); ~1842-3386 ns/op typical on CI",
      "note": "x"
    },
    "WindowFunction": {
      "current_performance": "~648 ns/op on Apple M4 (median of 20 runs, re-measured 2026-01-01); CI",
      "note": "x"
    },
    "CTE": {
      "current_performance": "~683 ns/op on Apple M4 (median of 20 runs, re-measured 2026-01-01); CI",
      "note": "x"
    },
    "INSERT": {
      "current_performance": "~433 ns/op on Apple M4 (median of 20 runs, re-measured 2026-01-01); CI",
      "note": "x"
    }
  }
}
`

func TestRecordBaselines(t *testing.T) {
	got, err := recordBaselines(baselinesFixture, sampleMedians, 20, "Apple M4", "v1.18.0", "2026-11-30")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"updated": "2026-11-30"`,
		`"~271 ns/op on Apple M4 (median of 20 runs at v1.18.0, measured 2026-11-30); ~467-918 ns/op typical on CI (range over 9 runs)"`,
		`"~919 ns/op on Apple M4 (median of 20 runs at v1.18.0, measured 2026-11-30); ~1842-3386 ns/op typical on CI"`,
		`"~466 ns/op on Apple M4`, `"~478 ns/op on Apple M4`, `"~304 ns/op on Apple M4`,
		`"ns_per_op": 800`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q", want)
		}
	}
}

func TestCheckParseFigures(t *testing.T) {
	m := metrics{ParseNsPerOp: 271, MeasuredAt: "2026-11-30"}
	site, err := recordSite(siteFixture, sampleMedians, 20, "Apple M4", "1.27", "v1.18.0", "2026-11-30")
	if err != nil {
		t.Fatal(err)
	}
	base, err := recordBaselines(baselinesFixture, sampleMedians, 20, "Apple M4", "v1.18.0", "2026-11-30")
	if err != nil {
		t.Fatal(err)
	}
	if p := checkParseFigures(site, base, m); len(p) != 0 {
		t.Fatalf("recorded files should match, got %v", p)
	}
	p := checkParseFigures(siteFixture, baselinesFixture, m)
	if len(p) != 3 {
		t.Fatalf("stale files: got %d problems %v, want 3 (site ns, site date, baselines note)", len(p), p)
	}
	for i, want := range []string{"Simple SELECT is 363 ns", "measuredOn is 2026-01-01", "SimpleSelect notes 363 ns measured 2026-01-01"} {
		if !strings.Contains(p[i], want) {
			t.Errorf("problem %d = %q, want it to contain %q", i, p[i], want)
		}
	}
}

// TestRecordMatchesRepoFiles keeps the patterns in step with the real files:
// recording each file's own current figures must succeed and change nothing.
func TestRecordMatchesRepoFiles(t *testing.T) {
	root := filepath.Join("..", "..")
	site, err := os.ReadFile(filepath.Join(root, siteMetricsPath))
	if err != nil {
		t.Fatal(err)
	}
	base, err := os.ReadFile(filepath.Join(root, baselinesPath))
	if err != nil {
		t.Fatal(err)
	}
	medians := map[string]int{}
	for _, c := range parseCases {
		mm := siteNsPattern(c.site).FindStringSubmatch(string(site))
		if mm == nil {
			t.Fatalf("%s: no PARSE_BENCHMARKS entry for %q", siteMetricsPath, c.site)
		}
		var ns int
		fmt.Sscan(string(site)[strings.Index(string(site), mm[0])+len(mm[1]):], &ns)
		medians[c.sub] = ns
	}
	date := siteMeasuredAt.FindStringSubmatch(string(site))[1]
	hw := siteHardware.FindStringSubmatch(string(site))
	gov := siteGoVersion.FindStringSubmatch(string(site))
	if hw == nil || gov == nil {
		t.Fatalf("%s: BENCH_ENV hardware/goVersion not found", siteMetricsPath)
	}
	src := siteSource.FindString(string(site))
	var runs int
	var tag string
	if _, err := fmt.Sscanf(src[strings.Index(src, "median of "):], "median of %d runs at %s", &runs, &tag); err != nil {
		t.Fatalf("%s source %q is not in recorder format: %v", siteMetricsPath, src, err)
	}
	tag = strings.TrimSuffix(tag, ",")
	hardware := strings.TrimSuffix(strings.TrimPrefix(hw[0], "BENCH_ENV = {\n  hardware: '"), "'")
	goVer := strings.TrimSuffix(strings.TrimPrefix(gov[0], "\n  goVersion: 'Go "), "'")

	gotSite, err := recordSite(string(site), medians, runs, hardware, goVer, tag, date)
	if err != nil {
		t.Fatal(err)
	}
	if gotSite != string(site) {
		t.Errorf("%s: recording its own figures changed the file", siteMetricsPath)
	}
	gotBase, err := recordBaselines(string(base), medians, runs, hardware, tag, date)
	if err != nil {
		t.Fatal(err)
	}
	if gotBase != string(base) {
		t.Errorf("%s: recording the site's figures changed the file; the two have drifted", baselinesPath)
	}
}

// writeParseFixtures writes the website and baselines fixtures into the
// working directory, for tests that run the tool against a temp repo root.
func writeParseFixtures(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(siteMetricsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(siteMetricsPath, []byte(siteFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baselinesPath, []byte(baselinesFixture), 0o644); err != nil {
		t.Fatal(err)
	}
}
