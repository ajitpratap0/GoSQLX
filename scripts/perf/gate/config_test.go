// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

// Tests of the perf tooling's configuration (W0-15): the toolchain pin of the
// perf workflows, GOMEMLIMIT next to every GOGC=off measurement, the shell
// helpers in scripts/perf/lib.sh and the full-matrix suite. They read the
// repository files, so they run from scripts/perf/gate.

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/racedetect"
	"gopkg.in/yaml.v3"
)

const repoRoot = "../../.."

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var perfWorkflows = []string{".github/workflows/perf-gate.yml", ".github/workflows/perf-dispatch.yml", ".github/workflows/bench-compare.yml"}

// TestPerfWorkflowsPinOneGoToolchain: perf numbers from the gate and from the
// competitor harness are only comparable when both are built by the same Go
// release (C0 found the gate on 1.26.1 from go.mod and the harness on 1.26.9).
// Each workflow pins PERF_GO_VERSION to the same exact release, every
// setup-go step uses it without check-latest, and GOTOOLCHAIN=local stops a
// go.mod from switching toolchains behind the pin.
func TestPerfWorkflowsPinOneGoToolchain(t *testing.T) {
	pinRe := regexp.MustCompile(`(?m)^\s+PERF_GO_VERSION:\s*'?([0-9]+\.[0-9]+\.[0-9]+)'?\s*$`)
	pins := map[string]string{}
	for _, wf := range perfWorkflows {
		src := readRepoFile(t, wf)
		m := pinRe.FindAllStringSubmatch(src, -1)
		if len(m) != 1 {
			t.Fatalf("%s: want exactly one PERF_GO_VERSION: 'X.Y.Z' in the workflow env, found %d", wf, len(m))
		}
		pins[wf] = m[0][1]
		if !regexp.MustCompile(`(?m)^\s+GOTOOLCHAIN:\s*local\s*$`).MatchString(src) {
			t.Errorf("%s: GOTOOLCHAIN must be local so go.mod cannot switch toolchains", wf)
		}
		if strings.Contains(src, "go-version-file") {
			t.Errorf("%s: setup-go must use the pinned PERF_GO_VERSION, not go-version-file", wf)
		}
		steps := strings.Split(src, "uses: actions/setup-go@")[1:]
		if len(steps) == 0 {
			t.Fatalf("%s: no setup-go step", wf)
		}
		for i, step := range steps {
			with := step
			if j := strings.Index(with, "- name:"); j >= 0 {
				with = with[:j]
			}
			if !strings.Contains(with, "go-version: ${{ env.PERF_GO_VERSION }}") {
				t.Errorf("%s: setup-go step %d does not use go-version: ${{ env.PERF_GO_VERSION }}", wf, i+1)
			}
			if !strings.Contains(with, "check-latest: false") {
				t.Errorf("%s: setup-go step %d must set check-latest: false", wf, i+1)
			}
		}
	}
	for _, wf := range perfWorkflows[1:] {
		if a, b := pins[perfWorkflows[0]], pins[wf]; a != b {
			t.Errorf("perf workflows pin different toolchains: %s=%s, %s=%s", perfWorkflows[0], a, wf, b)
		}
	}
}

// TestGCOffMeasurementsSetGOMEMLIMIT: every place a perf script or workflow
// turns the collector off also bounds the heap, so first-touch page faults do
// not pollute timings and profiles (C0 methodology finding 2).
func TestGCOffMeasurementsSetGOMEMLIMIT(t *testing.T) {
	files := []string{"scripts/perf/ab.sh", "scripts/perf/profile.sh", "scripts/perf/profile-regressed.sh", "Taskfile.yml", "scripts/perf/baseline/main.go"}
	files = append(files, perfWorkflows...)
	// The baseline recorder gates absolute allocs/op and B/op only and runs
	// without a limit on purpose (no GC, so no pool drains): see gcOffEnv in
	// scripts/perf/baseline. Only files listed here may carry the marker.
	exempt := map[string]bool{"scripts/perf/baseline/main.go": true}
	const marker = "perf:no-gomemlimit"
	for _, f := range files {
		var lines []string
		sc := bufio.NewScanner(strings.NewReader(readRepoFile(t, f)))
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		for i, raw := range lines {
			n := i + 1
			line := strings.TrimSpace(raw)
			// Comments and Taskfile descriptions only talk about GOGC=off.
			if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "desc:") || !gcoffToken.MatchString(line) {
				continue
			}
			if strings.Contains(line, marker) {
				if !exempt[f] {
					t.Errorf("%s:%d: %s is reserved for the baseline recorder: %s", f, n, marker, line)
				}
				continue
			}
			if !gcoffSegmentsBounded(line) && !yamlSiblingKey(lines, i, "GOMEMLIMIT:") {
				t.Errorf("%s:%d sets GOGC=off without GOMEMLIMIT (use perf_gcoff_env from scripts/perf/lib.sh): %s", f, n, line)
			}
		}
	}
	// The competitor harness lives in its own module; its default must match.
	lib := readRepoFile(t, "scripts/perf/lib.sh")
	m := regexp.MustCompile(`(?m)^PERF_GOMEMLIMIT_DEFAULT=(\S+)$`).FindStringSubmatch(lib)
	if m == nil {
		t.Fatal("scripts/perf/lib.sh: no PERF_GOMEMLIMIT_DEFAULT")
	}
	pub := readRepoFile(t, "benchmarks/compare/cmd/publish/main.go")
	if want := `defaultGOMEMLIMIT = "` + m[1] + `"`; !strings.Contains(pub, want) {
		t.Errorf("benchmarks/compare/cmd/publish: want %s, the scripts/perf/lib.sh default", want)
	}
}

// gcoffSegmentsBounded reports whether every GOGC=off on line sits in a
// shell segment (delimited by ( ) ; | &) that also names GOMEMLIMIT or the
// gcoff_env array scripts fill from perf_gcoff_env. Checking the segment, not
// the whole line, keeps a one-line if/else honest: a GOMEMLIMIT in one branch
// must not cover a bare GOGC=off in the other.
func gcoffSegmentsBounded(line string) bool {
	const seps = "();|&"
	for _, loc := range gcoffToken.FindAllStringIndex(line, -1) {
		start := strings.LastIndexAny(line[:loc[0]], seps) + 1
		end := len(line)
		if j := strings.IndexAny(line[loc[1]:], seps); j >= 0 {
			end = loc[1] + j
		}
		seg := line[start:end]
		if !strings.Contains(seg, "GOMEMLIMIT") && !strings.Contains(seg, "gcoff_env") {
			return false
		}
	}
	return true
}

var gcoffToken = regexp.MustCompile(`GOGC[=:]\s*'?off`)

// TestGCOffSegmentLint pins the lint above on the shapes it must tell apart,
// including the one-line if/else of run_arm in scripts/perf/ab.sh.
func TestGCOffSegmentLint(t *testing.T) {
	for _, tc := range []struct {
		line string
		ok   bool
	}{
		{`if [ "$config" = gcoff ]; then envs=("${gcoff_env[@]}" GOMAXPROCS=1); else envs=(-u GOGC -u GOMEMLIMIT GOMAXPROCS=1); fi`, true},
		{`if [ "$config" = gcoff ]; then envs=(GOGC=off GOMAXPROCS=1); else envs=(-u GOGC -u GOMEMLIMIT GOMAXPROCS=1); fi`, false},
		{`envs=(GOMEMLIMIT=64MiB GOGC=off GOMAXPROCS=1)`, true},
		{`env GOGC=off go test ./... && env GOMEMLIMIT=64MiB go test ./...`, false},
		{`env GOGC=off GOMEMLIMIT=64MiB go test ./...`, true},
		{`GOGC: 'off'`, false},
	} {
		if got := gcoffSegmentsBounded(tc.line); got != tc.ok {
			t.Errorf("gcoffSegmentsBounded(%q) = %v, want %v", tc.line, got, tc.ok)
		}
	}
}

// yamlSiblingKey reports whether the YAML mapping that holds lines[i] (the
// contiguous lines at its indentation) also has a key starting with key, as
// in a Taskfile or workflow env block with GOGC: 'off' and GOMEMLIMIT on
// separate lines.
func yamlSiblingKey(lines []string, i int, key string) bool {
	indent := func(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }
	want := indent(lines[i])
	for _, step := range []int{-1, 1} {
		for j := i + step; j >= 0 && j < len(lines); j += step {
			l := lines[j]
			if strings.TrimSpace(l) == "" || indent(l) != want {
				break
			}
			if strings.HasPrefix(strings.TrimSpace(l), key) {
				return true
			}
		}
	}
	return false
}

// bashLib runs a snippet with scripts/perf/lib.sh sourced.
func bashLib(t *testing.T, env []string, script string) string {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	cmd := exec.Command("bash", "-c", `set -euo pipefail; . "$1"; `+script, "bash", filepath.Join(repoRoot, "scripts", "perf", "lib.sh"))
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash: %v\n%s", err, out)
	}
	return string(out)
}

func TestGCOffEnvSetsTheMemoryLimit(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"default", []string{"PERF_GOMEMLIMIT="}, "GOGC=off\nGOMEMLIMIT=64MiB\n"},
		{"override", []string{"PERF_GOMEMLIMIT=1GiB"}, "GOGC=off\nGOMEMLIMIT=1GiB\n"},
		{"off unsets an inherited limit", []string{"PERF_GOMEMLIMIT=off"}, "-u\nGOMEMLIMIT\nGOGC=off\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := bashLib(t, tc.env, "perf_gcoff_env"); got != tc.want {
				t.Errorf("perf_gcoff_env = %q, want %q", got, tc.want)
			}
			// The arguments must work as given: env(1) applies them.
			got := bashLib(t, append(tc.env, "GOMEMLIMIT=inherited"), `a=(); while IFS= read -r kv; do a+=("$kv"); done < <(perf_gcoff_env); env "${a[@]}" sh -c 'echo "GOGC=$GOGC GOMEMLIMIT=${GOMEMLIMIT:-unset}"'`)
			wantLimit := strings.TrimPrefix(strings.Split(strings.TrimSpace(tc.want), "\n")[1], "GOMEMLIMIT=")
			if strings.HasPrefix(tc.want, "-u") {
				wantLimit = "unset"
			}
			if want := "GOGC=off GOMEMLIMIT=" + wantLimit + "\n"; got != want {
				t.Errorf("env with perf_gcoff_env: got %q, want %q", got, want)
			}
		})
	}
}

// TestGOMEMLIMITIsValidated: a value the Go runtime rejects would make every
// benchmark binary panic at startup, so the scripts refuse it up front.
func TestGOMEMLIMITIsValidated(t *testing.T) {
	for _, v := range []string{"", "off", "64MiB", "1GiB", "512KiB", "4TiB", "100B", "67108864"} {
		bashLib(t, []string{"PERF_GOMEMLIMIT=" + v}, "perf_check_gomemlimit")
	}
	for _, v := range []string{"64Mi", "64MB", "64KB", "6.4MiB", "-1", "abc", "64 MiB", "MiB", "1PiB", "1EiB"} {
		cmd := exec.Command("bash", "-c", `. "$1"; perf_check_gomemlimit`, "bash", filepath.Join(repoRoot, "scripts", "perf", "lib.sh"))
		cmd.Env = append(os.Environ(), "PERF_GOMEMLIMIT="+v)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("PERF_GOMEMLIMIT=%q accepted", v)
		} else if !strings.Contains(string(out), "PERF_GOMEMLIMIT must be") {
			t.Errorf("PERF_GOMEMLIMIT=%q: no clear message: %s", v, out)
		}
	}
}

// TestWorkflowGOMEMLIMITCheckMatchesLib: perf-dispatch.yml validates the
// gomemlimit input inline, before checkout; it must accept exactly what
// perf_check_gomemlimit accepts.
func TestWorkflowGOMEMLIMITCheckMatchesLib(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	lines := strings.Split(readRepoFile(t, ".github/workflows/perf-dispatch.yml"), "\n")
	var script []string
	for i, l := range lines {
		if strings.TrimSpace(l) != "- name: Validate inputs" {
			continue
		}
		j := i + 1
		for ; j < len(lines) && strings.TrimSpace(lines[j]) != "run: |"; j++ {
		}
		for j++; j < len(lines) && strings.TrimSpace(lines[j]) != ""; j++ {
			script = append(script, strings.TrimPrefix(lines[j], "          "))
		}
		break
	}
	if len(script) == 0 {
		t.Fatal("perf-dispatch.yml: no \"Validate inputs\" run block")
	}
	lib := filepath.Join(repoRoot, "scripts", "perf", "lib.sh")
	for _, v := range []string{"", "off", "64MiB", "1GiB", "100B", "67108864", "64Mi", "64MB", "6.4MiB", "-1", "abc", "64 MiB", "MiB", "B", "4TiB", "1PiB", "1EiB"} {
		wf := exec.Command("bash", "-c", strings.Join(script, "\n"))
		wf.Env = append(os.Environ(), "LIMIT="+v)
		wfOK := wf.Run() == nil
		lc := exec.Command("bash", "-c", `. "$1"; perf_check_gomemlimit 2>/dev/null`, "bash", lib)
		lc.Env = append(os.Environ(), "PERF_GOMEMLIMIT="+v)
		libOK := lc.Run() == nil
		if wfOK != libOK {
			t.Errorf("gomemlimit %q: workflow accepts=%v, lib.sh accepts=%v", v, wfOK, libOK)
		}
	}
}

func TestCPUModelIsRecorded(t *testing.T) {
	got := strings.TrimSpace(bashLib(t, nil, "perf_cpu_model"))
	if got == "" || strings.HasPrefix(got, "unknown") && runtime.GOOS == "linux" {
		t.Fatalf("perf_cpu_model = %q, want a model name", got)
	}
	if !strings.HasSuffix(got, ")") {
		t.Errorf("perf_cpu_model = %q, want the architecture in parentheses", got)
	}
}

// valgrindSummary is cachegrind's stderr summary with --cache-sim=yes
// (valgrind 3.22, as installed on ubuntu-24.04 runners).
const valgrindSummary = `==4242== Cachegrind, a high-precision tracing profiler
==4242== 
==4242== I refs:        2,149,394
==4242== I1  misses:        1,276
==4242== LLi misses:        1,232
==4242== I1  miss rate:      0.06%
==4242== LLi miss rate:      0.06%
==4242== 
==4242== D refs:          758,433  (542,105 rd   + 216,328 wr)
==4242== D1  misses:       14,357  ( 12,198 rd   +   2,159 wr)
==4242== LLd misses:        9,032  (  7,920 rd   +   1,112 wr)
==4242== D1  miss rate:       1.9% (    2.3%     +     1.0%  )
==4242== LLd miss rate:       1.2% (    1.5%     +     0.5%  )
==4242== 
==4242== LL refs:          15,633  ( 13,474 rd   +   2,159 wr)
==4242== LL misses:        10,264  (  9,152 rd   +   1,112 wr)
==4242== LL miss rate:        0.4% (    0.3%     +     0.5%  )
`

func TestCachegrindCountsParseTheSummary(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	full := write("full.log", valgrindSummary)
	if got := bashLib(t, nil, `perf_cachegrind_counts "`+full+`"`); got != "2149394 1276 1232 758433 14357 9032\n" {
		t.Errorf("cache-sim summary: got %q", got)
	}
	// --cache-sim=no (the perf gate's instruction counts): only I refs.
	irOnly := write("ir.log", "==7== I refs:        123,456,789\n")
	if got := bashLib(t, nil, `perf_cachegrind_counts "`+irOnly+`"`); got != "123456789 0 0 0 0 0\n" {
		t.Errorf("Ir-only summary: got %q", got)
	}
	empty := write("empty.log", "valgrind: failed to start tool\n")
	if got := bashLib(t, nil, `if perf_cachegrind_counts "`+empty+`"; then echo parsed; else echo failed; fi`); got != "failed\n" {
		t.Errorf("a log without I refs must fail, got %q", got)
	}
}

// TestMatrixSuiteCoversEveryBenchmarkPackage: the full-matrix mode of the
// perf gate runs the suite scripts/perf/matrix-suite.sh prints, which must
// name every package with benchmarks that `task bench:matrix` runs (./pkg/...
// and ./wasm/internal/... except the CGO-only cbinding), each once, with the
// regex ".". The expected set is computed here independently of the script.
func TestMatrixSuiteCoversEveryBenchmarkPackage(t *testing.T) {
	want := map[string]bool{}
	benchRe := regexp.MustCompile(`(?m)^func Benchmark\w*\(`)
	for _, top := range []string{"pkg", "wasm/internal"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, top), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, "_test.go") {
				return err
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if benchRe.Match(src) {
				rel, err := filepath.Rel(repoRoot, filepath.Dir(p))
				if err != nil {
					return err
				}
				if rel = filepath.ToSlash(rel); rel != "pkg/cbinding" {
					want["./"+rel] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !want["./pkg/gosqlx"] || !want["./pkg/sql/tokenizer"] {
		t.Fatalf("benchmark package walk found %v, which lacks pkg/gosqlx or pkg/sql/tokenizer", want)
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	out, err := exec.Command("bash", filepath.Join(repoRoot, "scripts", "perf", "matrix-suite.sh"), repoRoot).CombinedOutput()
	if err != nil {
		t.Fatalf("matrix-suite.sh: %v\n%s", err, out)
	}
	got := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) != 2 || f[1] != "." {
			t.Errorf("matrix suite: want \"<package> .\", got %q", sc.Text())
			continue
		}
		if got[f[0]] {
			t.Errorf("matrix suite: %s listed twice", f[0])
		}
		got[f[0]] = true
	}
	var missing, extra []string
	for p := range want {
		if !got[p] {
			missing = append(missing, p)
		}
	}
	for p := range got {
		if !want[p] {
			extra = append(extra, p)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 {
		t.Errorf("matrix suite misses benchmark packages: %v", missing)
	}
	if len(extra) > 0 {
		t.Errorf("matrix suite lists packages without benchmarks: %v", extra)
	}
}

// TestProfileCachegrindTable runs scripts/perf/profile.sh end to end with a
// stub valgrind on PATH (macOS and most dev machines have none) and checks
// the per-operation table: the counts of the two runs are differenced and
// divided by the extra iterations, so start-up cost cancels. The stub's
// counts are 1e6 + 5000n instructions and 100 + 7n L1i misses for n
// operations.
func TestProfileCachegrindTable(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the gosqlx test binary")
	}
	if racedetect.Enabled {
		// The test drives profile.sh, which builds and runs a separate
		// (uninstrumented) test binary: the race detector has nothing to
		// check here, and the build dominates this package's race run. The
		// CI Test (ubuntu-latest) job runs it without -race.
		t.Skip("script integration test; runs without -race")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	stubDir := t.TempDir()
	stub := `#!/usr/bin/env bash
n=0 out=""
for a in "$@"; do
	case $prev in -n) n=$a ;; esac
	case $a in --cachegrind-out-file=*) out=${a#*=} ;; --help|--version) echo valgrind-stub; exit 0 ;; esac
	prev=$a
done
[ -n "$out" ] && : > "$out"
{
	echo "==1== I refs:        $((1000000 + 5000 * n))"
	echo "==1== I1  misses:        $((100 + 7 * n))"
	echo "==1== LLi misses:        $((50 + n))"
	echo "==1== D refs:          $((400000 + 2000 * n))  (1 rd   + 1 wr)"
	echo "==1== D1  misses:       $((300 + 3 * n))  ( 1 rd   +   1 wr)"
	echo "==1== LLd misses:        $((200 + 2 * n))  (  1 rd   +   1 wr)"
} >&2
`
	if err := os.WriteFile(filepath.Join(stubDir, "valgrind"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "perf", "profile.sh"), "-o", out, "-t", "1x", "-q", "join")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"), "CG_ITERS=10 110")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("profile.sh: %v\n%s", err, b)
	}
	summary, err := os.ReadFile(filepath.Join(out, "summary.md"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "| join | 5000 | 7.00 | 0.1400 | 1.00 | 3.00 | 2.00 |"; !strings.Contains(string(summary), want) {
		t.Errorf("summary lacks the cachegrind row %q:\n%s", want, summary)
	}
	if !strings.Contains(string(summary), "Runner CPU: `") {
		t.Errorf("summary does not name the runner CPU:\n%s", summary)
	}
	env, err := os.ReadFile(filepath.Join(out, "env.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(env), "gcoff env:   GOGC=off GOMEMLIMIT=") {
		t.Errorf("env.txt does not record the GOGC=off environment:\n%s", env)
	}
}

// TestPlanHelpersInLib exercises a gate-written plan and the shell consumer.
func TestPlanHelpersInLib(t *testing.T) {
	needs := []PlanNeed{{Line: 0, Name: "BenchmarkWarm", Regex: exactBenchRegex("BenchmarkWarm"), More: 1, Have: 20, Target: 21}, {Line: 0, Name: "BenchmarkA/a+b", Regex: exactBenchRegex("BenchmarkA/a+b"), More: 3, Have: 20, Target: 23}, {Line: 2, Name: "BenchmarkB/x", Regex: exactBenchRegex("BenchmarkB/x"), More: 2, Have: 20, Target: 22}}
	var plan strings.Builder
	if err := WritePlan(&plan, needs, map[int]string{0: "BenchmarkWarm", 2: "BenchmarkOther"}, .001, 3, DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plan.tsv")
	if err := os.WriteFile(path, []byte(plan.String()), 0600); err != nil {
		t.Fatal(err)
	}
	env := []string{"PLAN=" + path}
	if got := bashLib(t, env, `perf_plan_max "$PLAN"`); got != "3\n" {
		t.Errorf("max = %q", got)
	}
	for _, tc := range []struct{ r, lines, regex string }{{"0", "0\n2\n", "^BenchmarkWarm$|^BenchmarkA$/^a\\+b$\n"}, {"1", "0\n2\n", "^BenchmarkWarm$|^BenchmarkA$/^a\\+b$\n"}, {"2", "0\n", "^BenchmarkWarm$|^BenchmarkA$/^a\\+b$\n"}, {"3", "", ""}} {
		if got := bashLib(t, append(env, "R="+tc.r), `perf_plan_lines "$PLAN" "$R"`); got != tc.lines {
			t.Errorf("R=%s lines %q want %q", tc.r, got, tc.lines)
		}
		if got := bashLib(t, append(env, "R="+tc.r), `perf_plan_regex "$PLAN" 0 "$R"`); got != tc.regex {
			t.Errorf("R=%s regex %q want %q", tc.r, got, tc.regex)
		}
	}
	if got := bashLib(t, env, `perf_plan_regex "$PLAN" 2 0`); got != "^BenchmarkOther$|^BenchmarkB$/^x$\n" {
		t.Errorf("warmup = %q", got)
	}
	empty := filepath.Join(t.TempDir(), "empty.tsv")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got := bashLib(t, []string{"PLAN=" + empty}, `perf_plan_max "$PLAN"`); got != "0\n" {
		t.Errorf("empty max %q", got)
	}
	// Retry moves seed0 by 2K first. Each attempt's extension must avoid
	// both its own base/head block and its own A/A' block.
	bashLib(t, nil, `for seed0 in 100 140; do
   for j in $(awk 'BEGIN {for(j=21;j<=200;j++)print j}'); do
     seed=$(perf_ext_seed "$seed0" 20 "$j")
     [ "$seed" -eq "$((seed0+20+j))" ] || exit 1
     [ "$seed" -gt "$((seed0+40))" ] || exit 1
   done
 done`)
}

func TestPerfGateBudgetFitsTheJob(t *testing.T) {
	gateSrc := readRepoFile(t, ".github/workflows/perf-gate.yml")
	dispatch := readRepoFile(t, ".github/workflows/perf-dispatch.yml")
	ab := readRepoFile(t, "scripts/perf/ab.sh")
	input := regexp.MustCompile(`(?s)\n      power_budget:\n(.*?)(?:\n      [a-z_]+:|\n\S)`).FindStringSubmatch(dispatch)
	if input == nil {
		t.Fatal("power_budget dispatch input missing")
	}
	def := regexp.MustCompile(`(?m)^\s+default:\s*['"]?([0-9]+)['"]?\s*$`).FindStringSubmatch(input[1])
	if def == nil {
		t.Fatal("power_budget numeric default missing")
	}
	for _, src := range []string{gateSrc, dispatch} {
		if !strings.Contains(src, `-B "${POWER_BUDGET:-`+def[1]+`}" -E 2100`) {
			t.Errorf("gate flags must pass power budget %s and absolute deadline", def[1])
		}
	}
	// The PR gate: literal job and step timeouts.
	gate := struct {
		Jobs map[string]struct {
			TimeoutMinutes int `yaml:"timeout-minutes"`
			Steps          []struct {
				Name           string `yaml:"name"`
				TimeoutMinutes int    `yaml:"timeout-minutes"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}{}
	if err := yaml.Unmarshal([]byte(gateSrc), &gate); err != nil {
		t.Fatal(err)
	}
	limits := [][2]string{{strconv.Itoa(gate.Jobs["gate"].TimeoutMinutes), ""}}
	for _, st := range gate.Jobs["gate"].Steps {
		if st.Name == "Run perf gate" {
			limits[0][1] = strconv.Itoa(st.TimeoutMinutes)
		}
	}
	// The dispatch: gate-mode branch of the timeout expressions.
	expr := regexp.MustCompile(`timeout-minutes:\s*\$\{\{[^\n]*\|\|\s*([0-9]+)\s*\}\}`).FindAllStringSubmatch(dispatch, -1)
	if len(expr) < 2 {
		t.Fatalf("dispatch job/step timeout expressions missing: %v", expr)
	}
	limits = append(limits, [2]string{expr[0][1], expr[1][1]})
	for i, src := range []string{gateSrc, dispatch} {
		job, step := limits[i][0], limits[i][1]
		// After a regression the profile step runs too (scripts/perf/profile-regressed.sh).
		prof := regexp.MustCompile(`(?s)- name: Profile the regressed benchmarks.*?\n\s+timeout-minutes:\s*([0-9]+)\n`).FindStringSubmatch(src)
		if prof == nil || job == "0" || step == "" || step == "0" {
			t.Fatalf("workflow %d: gate job %q, step %q or profile step timeout missing", i, job, step)
		}
		bashLib(t, []string{"B=" + def[1], "JOB=" + job, "STEP=" + step, "PROF=" + prof[1]}, `[ "$STEP" -ge "$((22+(B+59)/60+1))" ]; [ "$((STEP+PROF))" -le "$((JOB-3))" ]; [ "$PROF" -le 5 ]; [ "$JOB" -le 50 ]`)
		bashLib(t, []string{"STEP=" + step}, `[ 2100 -lt "$((STEP*60))" ]`)
	}
	if !regexp.MustCompile(`(?m)\b(?:power_budget|budget|ext_budget)=` + def[1] + `\b`).MatchString(ab) {
		t.Errorf("ab.sh -G default does not match workflow %s", def[1])
	}
}

// TestProfileRegressedUsesTheHeadBinaries runs scripts/perf/profile-regressed.sh
// over a fake ab.sh output directory whose "test binary" is a stub: it must
// profile only after a regression verdict, run the binary of the benchmark's
// suite line from its package directory with the exact regex and the GOGC=off
// environment, and list the profile in summary.md.
func TestProfileRegressedUsesTheHeadBinaries(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	dir := t.TempDir()
	write := func(rel, content string, executable bool) { putFile(t, dir, rel, content, executable) }
	write("suite.tsv", "0\t./pkg/gosqlx\t^BenchmarkParseE2E$\n1\t./pkg/sql/tokenizer\t^BenchmarkTokenize$\n", false)
	write("regressed.tsv", "BenchmarkTokenize/scratch/join\t1\t^BenchmarkTokenize$/^scratch$/^join$\n", false)
	write("src/head/pkg/sql/tokenizer/.keep", "", false)
	write("bin/head/L1/pkg_sql_tokenizer.test", `#!/usr/bin/env bash
for a in "$@"; do case $prev in -test.cpuprofile) : >"$a" ;; esac; prev=$a; done
echo "cwd=$(basename "$PWD") gogc=$GOGC limit=${GOMEMLIMIT:-unset} procs=$GOMAXPROCS args=$*"
`, true)
	run := func() string {
		cmd := exec.Command("bash", filepath.Join(repoRoot, "scripts", "perf", "profile-regressed.sh"), "-t", "1x", dir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("profile-regressed.sh: %v\n%s", err, out)
		}
		return string(out)
	}
	write("status", "pass\n", false)
	if out := run(); !strings.Contains(out, "nothing to profile") {
		t.Errorf("pass verdict: %s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "profile")); err == nil {
		t.Error("a pass verdict must not profile")
	}
	write("status", "regression\n", false)
	run()
	bench, err := readUnderErr(dir, "profile/Tokenize_scratch_join.bench.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cwd=tokenizer", "gogc=off", "limit=64MiB", "procs=1", "-test.bench ^BenchmarkTokenize$/^scratch$/^join$", "-test.cpu 1"} {
		if !strings.Contains(string(bench), want) {
			t.Errorf("stub run lacks %q: %s", want, bench)
		}
	}
	summary, err := readUnderErr(dir, "profile/summary.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(summary), "`profile/Tokenize_scratch_join.pprof`") {
		t.Errorf("summary.md: %s", summary)
	}
}
