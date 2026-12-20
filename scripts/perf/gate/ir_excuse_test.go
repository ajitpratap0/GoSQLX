// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// irCases renders instructions/op for perfdriver cases.
func irCases(vals map[string]float64) string {
	var b strings.Builder
	for name, v := range vals {
		fmt.Fprintf(&b, "%s 1 %g instructions/op\n", name, v)
	}
	return b.String()
}

func TestIrBenchmarkMapsPerfdriverCases(t *testing.T) {
	for in, want := range map[string]string{
		"BenchmarkPerfdriver/e2e/complex":           "BenchmarkParseE2E/complex",
		"BenchmarkPerfdriver/rw/postgresql/medium":  "BenchmarkParseRW/postgresql/medium",
		"BenchmarkPerfdriver/tpc/q1":                "",
		"BenchmarkPerfdriver/e2e/":                  "",
		"BenchmarkParseE2E/complex":                 "",
		"BenchmarkPerfdriverX/e2e/complex":          "",
		"BenchmarkPerfdriver/rw/postgresql/medium/": "BenchmarkParseRW/postgresql/medium/",
	} {
		if got := irBenchmark(in); got != want {
			t.Errorf("irBenchmark(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestIrMappingMatchesPerfdriverAndSuite: the mapping above relies on
// cmd/perfdriver naming its cases e2e/<query> and rw/<dialect>/<bucket> after
// BenchmarkParseE2E and BenchmarkParseRW, and on the gated suite running
// both. A rename on either side would silently turn every instruction rise
// back into an unexcusable one.
func TestIrMappingMatchesPerfdriverAndSuite(t *testing.T) {
	drv := readRepoFile(t, "cmd/perfdriver/main.go")
	for _, want := range []string{`out["e2e/"+q.ID]`, `out["rw/"+c.dialect+"/"+c.bucket.String()]`, "as BenchmarkParseE2E", "as BenchmarkParseRW"} {
		if !strings.Contains(drv, want) {
			t.Errorf("cmd/perfdriver/main.go no longer contains %q; update irBenchmark", want)
		}
	}
	suite := readRepoFile(t, "scripts/perf/gate-suite.txt")
	for _, want := range []string{"^BenchmarkParseE2E$", "^BenchmarkParseRW$"} {
		if !strings.Contains(suite, want) {
			t.Errorf("gate-suite.txt does not run %s, so its perfdriver cases have no timed match", want)
		}
	}
}

func TestInstructionRiseExcusedOnlyByASignificantlyFasterBenchmark(t *testing.T) {
	s := suite() // BenchmarkParseE2E/q00..q19
	faster := modify(s, func(i int, b *bench) {
		if i == 0 {
			b.ns *= 0.90
		}
	})
	slower := modify(s, func(i int, b *bench) {
		if i == 0 {
			b.ns *= 1.10
		}
	})
	const q = "BenchmarkPerfdriver/e2e/q00"
	irBase := map[string]float64{q: 100000, "BenchmarkPerfdriver/e2e/q01": 80000}
	for _, tc := range []struct {
		name        string
		head, aa    []bench
		irHead      map[string]float64
		final       bool
		want        Verdict
		wantExcused bool
		wantStatus  string
	}{
		{"excused: matching benchmark significantly faster", faster, s,
			map[string]float64{q: 106720, "BenchmarkPerfdriver/e2e/q01": 80000}, false, Pass, true, "+instructions (faster)"},
		{"not excused: matching benchmark neutral", s, s,
			map[string]float64{q: 106720, "BenchmarkPerfdriver/e2e/q01": 80000}, false, Regression, false, "**+instructions**"},
		{"not excused: matching benchmark slower", slower, s,
			map[string]float64{q: 106720, "BenchmarkPerfdriver/e2e/q01": 80000}, false, Regression, false, "**+instructions**"},
		{"not excused: another benchmark is faster", modify(s, func(i int, b *bench) {
			if i == 1 {
				b.ns *= 0.90
			}
		}), s, map[string]float64{q: 106720, "BenchmarkPerfdriver/e2e/q01": 80000}, false, Regression, false, "**+instructions**"},
		// A noisy A/A' stands the time rule down, so the timings cannot
		// excuse an instruction rise either: hard regression, not "noisy".
		{"not excused: A/A' noisy", faster, noisyAA(s),
			map[string]float64{q: 106720, "BenchmarkPerfdriver/e2e/q01": 80000}, false, Regression, false, "**+instructions**"},
		{"not excused: A/A' noisy on the re-run", faster, noisyAA(s),
			map[string]float64{q: 106720, "BenchmarkPerfdriver/e2e/q01": 80000}, true, Regression, false, "**+instructions**"},
		{"below the threshold needs no excuse", s, s,
			map[string]float64{q: 101000, "BenchmarkPerfdriver/e2e/q01": 80000}, false, Pass, false, "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.FinalAttempt = tc.final
			in := Inputs{
				Base: mustParse(t, arm(1, rounds, s)), Head: mustParse(t, arm(2, rounds, tc.head)), AA: mustParse(t, arm(3, rounds, tc.aa)),
				IrBase: mustParse(t, irCases(irBase)), IrHead: mustParse(t, irCases(tc.irHead)),
			}
			res := Evaluate(in, cfg)
			if res.Verdict != tc.want {
				t.Fatalf("verdict %s, want %s (%v)", res.Verdict, tc.want, res.Reasons)
			}
			var row *IrRow
			for i := range res.IrRows {
				if res.IrRows[i].Name == q {
					row = &res.IrRows[i]
				}
			}
			if row == nil {
				t.Fatalf("no Ir row for %s: %+v", q, res.IrRows)
			}
			if row.Bench != "BenchmarkParseE2E/q00" {
				t.Errorf("matched benchmark %q", row.Bench)
			}
			if wantRegress := tc.wantStatus == "**+instructions**"; row.Excused != tc.wantExcused || row.Regress != wantRegress {
				t.Errorf("excused %v regress %v, want %v and %v", row.Excused, row.Regress, tc.wantExcused, wantRegress)
			}
			if wantN := map[bool]int{true: 1, false: 0}[tc.wantExcused]; res.IrExcused != wantN {
				t.Errorf("IrExcused = %d, want %d", res.IrExcused, wantN)
			}
			md := Markdown(res, cfg, Meta{Mode: "enforce"})
			if want := fmt.Sprintf("| `e2e/q00` | +%.2f%% | `ParseE2E/q00` |", (tc.irHead[q]/irBase[q]-1)*100); !strings.Contains(md, want) {
				t.Errorf("report lacks %q:\n%s", want, md)
			}
			line := ""
			for l := range strings.SplitSeq(md, "\n") {
				if strings.HasPrefix(l, "| `e2e/q00` |") {
					line = l
				}
			}
			if !strings.HasSuffix(line, "| "+tc.wantStatus+" |") {
				t.Errorf("Ir row %q, want status %q", line, tc.wantStatus)
			}
			if tc.wantExcused && !strings.Contains(md, "significantly faster: reported, not a regression") {
				t.Errorf("report does not count the excused rise:\n%s", md)
			}
		})
	}
}

func TestInstructionRiseWithoutAMatchingBenchmarkIsARegression(t *testing.T) {
	s := suite()
	// Every benchmark is significantly faster, yet neither case has a timed
	// counterpart in the suite.
	fast := modify(s, func(_ int, b *bench) { b.ns *= 0.90 })
	in := Inputs{
		Base: mustParse(t, arm(1, rounds, s)), Head: mustParse(t, arm(2, rounds, fast)), AA: mustParse(t, arm(3, rounds, s)),
		IrBase: mustParse(t, irCases(map[string]float64{"BenchmarkPerfdriver/e2e/absent": 1000, "BenchmarkPerfdriver/other/x": 1000})),
		IrHead: mustParse(t, irCases(map[string]float64{"BenchmarkPerfdriver/e2e/absent": 1100, "BenchmarkPerfdriver/other/x": 1100})),
	}
	res := Evaluate(in, DefaultConfig())
	if res.Verdict != Regression || res.HardRegressed != 2 || res.IrExcused != 0 {
		t.Fatalf("verdict %s, hard %d, excused %d; want regression, 2, 0 (%v)", res.Verdict, res.HardRegressed, res.IrExcused, res.Reasons)
	}
	for _, r := range res.IrRows {
		if r.Bench != "" {
			t.Errorf("%s matched %q, want no match", r.Name, r.Bench)
		}
	}
}

func TestRegressedListNamesBenchmarksAndLines(t *testing.T) {
	s := suite()
	head := modify(s, func(i int, b *bench) {
		if i == 2 {
			b.allocs++
		}
	})
	label := func(a string) string {
		return strings.Replace(a, "pkg: github.com/ajitpratap0/GoSQLX/pkg/gosqlx\n", "pkg: github.com/ajitpratap0/GoSQLX/pkg/gosqlx\nsuite-line: 4\n", 1)
	}
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base := write("base.txt", label(arm(1, rounds, s)))
	hd := write("head.txt", label(arm(2, rounds, head)))
	aa := write("aa.txt", label(arm(3, rounds, s)))
	// q05's instructions rise with a neutral benchmark: listed too; q06's
	// case has no rise.
	irb := write("irb.txt", irCases(map[string]float64{"BenchmarkPerfdriver/e2e/q05": 1000, "BenchmarkPerfdriver/e2e/q06": 1000}))
	irh := write("irh.txt", irCases(map[string]float64{"BenchmarkPerfdriver/e2e/q05": 1100, "BenchmarkPerfdriver/e2e/q06": 1000}))
	reg := filepath.Join(dir, "regressed.tsv")
	code, err := realMain([]string{"-base", base, "-head", hd, "-aa", aa, "-ir-base", irb, "-ir-head", irh, "-regressed", reg, "-enforce"}, &bytes.Buffer{})
	if err != nil || code != 1 {
		t.Fatalf("code %d, err %v; want 1", code, err)
	}
	got, err := readUnderErr(dir, "regressed.tsv")
	if err != nil {
		t.Fatal(err)
	}
	want := "BenchmarkParseE2E/q02\t4\t^BenchmarkParseE2E$/^q02$\n" +
		"BenchmarkParseE2E/q05\t4\t^BenchmarkParseE2E$/^q05$\n"
	if string(got) != want {
		t.Errorf("regressed.tsv = %q, want %q", got, want)
	}
}

// irSample is one perfdriver sample as ab.sh records it: the counts of the
// short (n1) and long (n2) run and the derived instructions/op.
type irSample struct{ c1, c2 float64 }

const irN1, irN2 = 2000, 22000

// irRaw renders samples of BenchmarkPerfdriver/e2e/complex with their raw
// counts, as ab.sh writes them.
func irRaw(samples ...irSample) string {
	var b strings.Builder
	for _, s := range samples {
		fmt.Fprintf(&b, "BenchmarkPerfdriver/e2e/complex 1 %g instructions/op %d n1-ops %g n1-instructions %d n2-ops %g n2-instructions\n",
			math.Floor((s.c2-s.c1)/(irN2-irN1)), irN1, s.c1, irN2, s.c2)
	}
	return b.String()
}

// irDerived renders the derived samples only (an ab.sh without raw counts).
func irDerived(vals ...float64) string {
	var b strings.Builder
	for _, v := range vals {
		fmt.Fprintf(&b, "BenchmarkPerfdriver/e2e/complex 1 %g instructions/op\n", v)
	}
	return b.String()
}

// irFromDerived builds raw samples whose derived values are vals, with every
// short run at the same count: all the noise in the long run.
func irFromDerived(vals ...float64) []irSample {
	const c1 = 5e6 + irN1*100000
	out := make([]irSample, len(vals))
	for i, v := range vals {
		out[i] = irSample{c1, c1 + (irN2-irN1)*v}
	}
	return out
}

func irEvaluate(t *testing.T, base, head string) Result {
	t.Helper()
	s := suite()
	return Evaluate(Inputs{
		Base: mustParse(t, arm(1, rounds, s)), Head: mustParse(t, arm(2, rounds, s)), AA: mustParse(t, arm(3, rounds, s)),
		IrBase: mustParse(t, base), IrHead: mustParse(t, head),
	}, DefaultConfig())
}

// TestInstructionCountUsesTheMinimumSample: PR #1104 changed code off the
// parse path, yet two of the three head samples of e2e/complex (perf stat,
// run 50372190089) picked up about 8% extra instructions and the median rose
// 6.7%. The minima differ by 0.2%: not a regression. A real rise, every head
// sample at least 3% above every base sample, still is. Both with the raw
// counts ab.sh records now and with derived samples only (older ab.sh).
func TestInstructionCountUsesTheMinimumSample(t *testing.T) {
	base := []float64{109767, 109527, 108974}
	for _, tc := range []struct {
		name string
		head []float64
		want Verdict
	}{
		{"PR #1104 counter noise", []float64{116883, 109199, 118434}, Pass},
		{"real rise", []float64{113100, 113400, 114000}, Regression},
	} {
		for _, format := range []string{"raw counts", "derived only"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				b, h := irDerived(base...), irDerived(tc.head...)
				if format == "raw counts" {
					b, h = irRaw(irFromDerived(base...)...), irRaw(irFromDerived(tc.head...)...)
				}
				res := irEvaluate(t, b, h)
				if res.Verdict != tc.want {
					t.Fatalf("verdict %s, want %s (%v)", res.Verdict, tc.want, res.Reasons)
				}
				if len(res.IrRows) != 1 || res.IrRows[0].Cmp.Base != 108974 {
					t.Fatalf("Ir rows %+v, want one row with the base estimate 108974", res.IrRows)
				}
				if tc.want == Regression && !(res.IrRows[0].Cmp.DeltaPct >= 3) {
					t.Errorf("real rise reported as %+.2f%%", res.IrRows[0].Cmp.DeltaPct)
				}
			})
		}
	}
}

// TestInstructionCountMinimumPerRunLength: a disturbed short run lowers its
// derived sample, so the minimum of the derived samples is biased low. Here
// the head really executes 3% more instructions per operation, but one of its
// n1 runs picked up 4e7 extra instructions; that sample reads +1.0%, under
// the threshold, and the minimum of the derived samples would pass the change.
// The gate takes the minimum count of each run length instead, which no
// disturbance can lower, and reports the +3%.
func TestInstructionCountMinimumPerRunLength(t *testing.T) {
	const start = 5e6
	clean := func(perOp, noise1, noise2 float64) irSample {
		return irSample{start + irN1*perOp + noise1, start + irN2*perOp + noise2}
	}
	baseSamples := []irSample{clean(100000, 0, 0), clean(100000, 2e5, 9e6), clean(100000, 1e5, 3e6)}
	headSamples := []irSample{clean(103000, 4e7, 0), clean(103000, 3e5, 8e6), clean(103000, 0, 5e6)}
	derive := func(samples []irSample) []float64 {
		var out []float64
		for _, s := range samples {
			out = append(out, math.Floor((s.c2-s.c1)/(irN2-irN1)))
		}
		return out
	}
	// The hidden-regression premise: the derived samples alone pass.
	if d := derive(headSamples); d[0] != 101000 {
		t.Fatalf("contaminated sample derives %v, want 101000", d[0])
	}
	if res := irEvaluate(t, irDerived(derive(baseSamples)...), irDerived(derive(headSamples)...)); res.Verdict != Pass {
		t.Fatalf("premise: min of derived samples gives %s (%v), want pass (the bias this test is about)", res.Verdict, res.Reasons)
	}
	res := irEvaluate(t, irRaw(baseSamples...), irRaw(headSamples...))
	if res.Verdict != Regression {
		t.Fatalf("verdict %s, want regression (%v)", res.Verdict, res.Reasons)
	}
	if len(res.IrRows) != 1 {
		t.Fatalf("Ir rows %+v", res.IrRows)
	}
	c := res.IrRows[0].Cmp
	if c.Base != 100000 || c.Head != 103000 {
		t.Errorf("estimates base %v head %v, want 100000 and 103000", c.Base, c.Head)
	}
}

// TestIrEstimatesFallsBackOnInconsistentRawCounts: raw counts missing from
// some samples, operation counts that vary within an arm, or a long-run
// minimum not above the short-run one leave the minimum derived sample.
func TestIrEstimatesFallsBackOnInconsistentRawCounts(t *testing.T) {
	for name, in := range map[string]string{
		"partial raw": irRaw(irSample{2e8, 2.2e9}) + irDerived(90000),
		"varying n1": "BenchmarkPerfdriver/e2e/complex 1 100000 instructions/op 2000 n1-ops 2e8 n1-instructions 22000 n2-ops 2.2e9 n2-instructions\n" +
			"BenchmarkPerfdriver/e2e/complex 1 90000 instructions/op 4000 n1-ops 2e8 n1-instructions 22000 n2-ops 2.2e9 n2-instructions\n",
		"long not above short": "BenchmarkPerfdriver/e2e/complex 1 90000 instructions/op 2000 n1-ops 3e9 n1-instructions 22000 n2-ops 2.2e9 n2-instructions\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, est := irEstimates(mustParse(t, in), "BenchmarkPerfdriver/e2e/complex")
			if est != 90000 {
				t.Errorf("estimate %v, want the minimum derived sample 90000", est)
			}
		})
	}
}

// TestAbShRecordsRawInstructionCounts: the gate's per-length estimate needs
// ab.sh to write the raw counts under the units irEstimates reads.
func TestAbShRecordsRawInstructionCounts(t *testing.T) {
	ab := readRepoFile(t, "scripts/perf/ab.sh")
	want := `instructions/op $n1 ` + unitIrN1Ops + ` $i1 ` + unitIrN1Count + ` $n2 ` + unitIrN2Ops + ` $i2 ` + unitIrN2Count + `"`
	if !strings.Contains(ab, want) {
		t.Errorf("scripts/perf/ab.sh does not record the raw counts as %q", want)
	}
}
