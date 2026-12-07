package main

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
)

// Every BenchmarkPerformanceBaseline case is published in two more places
// besides metrics.json: the website's PARSE_BENCHMARKS table and the
// current_performance notes in performance_baselines.json. --record rewrites
// both from the same benchmark output so a release cannot refresh the README
// headline and leave the per-query figures behind; --claims checks them.
const (
	siteMetricsPath = "website/src/data/metrics.ts"
	baselinesPath   = "performance_baselines.json"
)

// parseCase maps a BenchmarkPerformanceBaseline sub-benchmark to its
// PARSE_BENCHMARKS name in website/src/data/metrics.ts.
type parseCase struct{ sub, site string }

var parseCases = []parseCase{
	{"SimpleSelect", "Simple SELECT"},
	{"INSERT", "INSERT"},
	{"CTE", "CTE"},
	{"WindowFunction", "Window Function"},
	{"ComplexQuery", "Complex Query"},
}

// parseMedians returns the rounded median ns/op of every parse case. All cases
// must be present with the same run count, so the published figures always
// come from one complete measurement.
func parseMedians(raw []byte) (map[string]int, int, error) {
	medians := make(map[string]int, len(parseCases))
	runs := 0
	for _, c := range parseCases {
		values, err := parseBaseline(raw, c.sub)
		if err != nil {
			return nil, 0, err
		}
		if runs != 0 && len(values) != runs {
			return nil, 0, fmt.Errorf("BenchmarkPerformanceBaseline/%s has %d samples, others have %d", c.sub, len(values), runs)
		}
		runs = len(values)
		medians[c.sub] = int(math.Round(median(values)))
	}
	return medians, runs, nil
}

// replaceOnce applies re to src, requiring exactly one match so a format
// change in the target file fails loudly instead of silently skipping it.
func replaceOnce(src string, re *regexp.Regexp, repl, what string) (string, error) {
	if n := len(re.FindAllStringIndex(src, -1)); n != 1 {
		return "", fmt.Errorf("%s: expected exactly one match, found %d", what, n)
	}
	return re.ReplaceAllString(src, repl), nil
}

func siteNsPattern(name string) *regexp.Regexp {
	return regexp.MustCompile(`(\{ name: '` + regexp.QuoteMeta(name) + `',[^}\n]*?nsPerOp: )\d+`)
}

var (
	siteMeasuredOn = regexp.MustCompile(`(measuredOn: ')[^']*(')`)
	siteSource     = regexp.MustCompile(`(source: 'BenchmarkPerformanceBaseline, )[^']*(')`)
	siteHardware   = regexp.MustCompile(`(BENCH_ENV = \{\n  hardware: ')[^']*(')`)
	siteGoVersion  = regexp.MustCompile(`(\n  goVersion: 'Go )[^']*(')`)
	baseUpdated    = regexp.MustCompile(`("updated": ")[^"]*(")`)
)

func baselineNotePattern(sub string) *regexp.Regexp {
	return regexp.MustCompile(`("` + regexp.QuoteMeta(sub) + `": \{[^}]*?"current_performance": ")~\d+ ns/op on [^(";]*\([^)";]*\)`)
}

// recordSite rewrites website/src/data/metrics.ts from a complete measurement.
func recordSite(src string, medians map[string]int, runs int, hardware, goVersion, tag, date string) (string, error) {
	var err error
	for _, c := range parseCases {
		if src, err = replaceOnce(src, siteNsPattern(c.site), "${1}"+strconv.Itoa(medians[c.sub]), siteMetricsPath+" PARSE_BENCHMARKS "+c.site); err != nil {
			return "", err
		}
	}
	edits := []struct {
		re         *regexp.Regexp
		value, why string
	}{
		{siteMeasuredOn, date, "measuredOn"},
		{siteSource, fmt.Sprintf("median of %d runs at %s, measured %s", runs, tag, date), "source"},
		{siteHardware, hardware, "BENCH_ENV.hardware"},
		{siteGoVersion, goVersion, "BENCH_ENV.goVersion"},
	}
	for _, e := range edits {
		if src, err = replaceOnce(src, e.re, "${1}"+e.value+"${2}", siteMetricsPath+" "+e.why); err != nil {
			return "", err
		}
	}
	return src, nil
}

// recordBaselines rewrites the measured part of each current_performance note
// and the updated date in performance_baselines.json. The CI ceilings,
// tolerances and quoted CI ranges are deliberately left alone.
func recordBaselines(src string, medians map[string]int, runs int, hardware, tag, date string) (string, error) {
	var err error
	for _, c := range parseCases {
		note := fmt.Sprintf("~%d ns/op on %s (median of %d runs at %s, measured %s)", medians[c.sub], hardware, runs, tag, date)
		if src, err = replaceOnce(src, baselineNotePattern(c.sub), "${1}"+note, baselinesPath+" "+c.sub); err != nil {
			return "", err
		}
	}
	return replaceOnce(src, baseUpdated, "${1}"+date+"${2}", baselinesPath+" updated")
}

var (
	siteSimpleNs   = regexp.MustCompile(`\{ name: 'Simple SELECT',[^}\n]*?nsPerOp: (\d+)`)
	siteMeasuredAt = regexp.MustCompile(`measuredOn: '([^']*)'`)
	baseSimpleNote = regexp.MustCompile(`"SimpleSelect": \{[^}]*?"current_performance": "~(\d+) ns/op on [^(";]*\([^)";]*measured ([0-9-]+)\)`)
)

// checkParseFigures reports where the website or performance_baselines.json
// disagree with metrics.json, which --record writes from the same run.
func checkParseFigures(site, baselines string, m metrics) []string {
	var problems []string
	want := strconv.Itoa(m.ParseNsPerOp)
	if mm := siteSimpleNs.FindStringSubmatch(site); mm == nil {
		problems = append(problems, siteMetricsPath+": Simple SELECT nsPerOp not found")
	} else if mm[1] != want {
		problems = append(problems, fmt.Sprintf("%s: Simple SELECT is %s ns; metrics.json measures %s ns", siteMetricsPath, mm[1], want))
	}
	if mm := siteMeasuredAt.FindStringSubmatch(site); mm == nil || mm[1] != m.MeasuredAt {
		got := "none"
		if mm != nil {
			got = mm[1]
		}
		problems = append(problems, fmt.Sprintf("%s: measuredOn is %s; metrics.json was measured %s", siteMetricsPath, got, m.MeasuredAt))
	}
	if mm := baseSimpleNote.FindStringSubmatch(baselines); mm == nil {
		problems = append(problems, baselinesPath+": SimpleSelect current_performance has no recorded measurement")
	} else if mm[1] != want || mm[2] != m.MeasuredAt {
		problems = append(problems, fmt.Sprintf("%s: SimpleSelect notes %s ns measured %s; metrics.json has %s ns measured %s", baselinesPath, mm[1], mm[2], want, m.MeasuredAt))
	}
	return problems
}
