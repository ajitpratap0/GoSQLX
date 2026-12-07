// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Command baseline records and checks the per-architecture benchmark baselines
// in benchmarks/baselines/<goarch>.json (PLAN section 2.7).
//
// A baseline stores ns/op (trend only, never gated), B/op and allocs/op for
// every benchmark of the gated suite (scripts/perf/gate-suite.txt). The check
// fails when allocs/op rises or B/op rises by more than 2 percent. Time is
// judged by the interleaved A/B gate (scripts/perf/ab.sh), not here.
//
// Usage:
//
//	go run ./scripts/perf/baseline -update            # re-measure and rewrite the file
//	go run ./scripts/perf/baseline                    # re-measure and check
//	go run ./scripts/perf/baseline -input out.txt     # check recorded `go test -bench -benchmem` output
//	go run ./scripts/perf/baseline -input out.txt -update
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const externalFileComment = "ns_per_op is trend-only. bytes_per_op and allocs_per_op are gated by scripts/perf/baseline (allocs/op must not rise, B/op may rise at most 2 percent). " +
	"Recorded from external benchmark output (-input); go_version is the toolchain declared with -go-version. Regenerate with: task bench:baseline:update"

const fileComment = "ns_per_op is trend-only. bytes_per_op and allocs_per_op are gated by scripts/perf/baseline " +
	"(allocs/op must not rise, B/op may rise at most 2 percent). Measured with GOGC=off and no GOMEMLIMIT (no GC, so no pool drains), -cpu 1, medians. " +
	"Regenerate with: task bench:baseline:update"

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "baseline:", err)
		os.Exit(exitCode(err))
	}
}

type usageError struct{ error }

func exitCode(err error) int {
	var ue usageError
	if errors.As(err, &ue) {
		return 2
	}
	return 1
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	update := fs.Bool("update", false, "rewrite the baseline file from a fresh measurement instead of checking")
	dir := fs.String("dir", "benchmarks/baselines", "directory holding <goarch>.json")
	arch := fs.String("arch", runtime.GOARCH, "architecture whose baseline to use")
	input := fs.String("input", "", "read `go test -bench -benchmem` output from this file instead of running the suite")
	suite := fs.String("suite", "scripts/perf/gate-suite.txt", "gated suite file")
	benchtime := fs.String("benchtime", "200ms", "-benchtime of each benchmark")
	goVersion := fs.String("go-version", "", "Go toolchain that produced -input (required with -update -input; never defaulted to the local toolchain)")
	count := fs.Int("count", 5, "samples per benchmark (the median is recorded)")
	if err := fs.Parse(args); err != nil {
		return usageError{err}
	}
	if *arch == "" || strings.Trim(*arch, "abcdefghijklmnopqrstuvwxyz0123456789") != "" {
		return usageError{fmt.Errorf("-arch must be a lowercase Go architecture name")}
	}
	if *count < 1 {
		return usageError{fmt.Errorf("-count must be positive")}
	}
	if *update && *input != "" && *goVersion == "" {
		return usageError{fmt.Errorf("-update -input requires -go-version (the toolchain that produced %s, e.g. go1.26.9): the local toolchain is not recorded for external output", *input)}
	}
	name := *arch + ".json"
	path := filepath.Join(*dir, name)

	var raw []byte
	if *input != "" {
		b, err := os.ReadFile(*input)
		if err != nil {
			return err
		}
		raw = b
	} else {
		if *arch != runtime.GOARCH {
			return usageError{fmt.Errorf("cannot measure %s on %s; use -input", *arch, runtime.GOARCH)}
		}
		b, err := measure(*suite, *benchtime, *count, stderr)
		if err != nil {
			return err
		}
		raw = b
	}
	if *input != "" {
		// A recorded run may come from another machine (CI artifacts): its
		// goarch header must match the baseline it is checked against or
		// written into.
		for _, g := range Goarchs(bytes.NewReader(raw)) {
			if g != *arch {
				return fmt.Errorf("%s reports goarch %q but -arch is %q", *input, g, *arch)
			}
		}
	}
	measured, err := Parse(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if len(measured) == 0 {
		return fmt.Errorf("no benchmarks with B/op and allocs/op found (was -benchmem set?)")
	}

	// Keep baseline reads and writes inside the chosen directory, including
	// when entries in that directory are symbolic links. User-selected input
	// and suite files have a separate, explicit CLI contract.
	root, err := os.OpenRoot(*dir)
	if err != nil {
		return fmt.Errorf("open baseline directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	if *update {
		f := File{Schema: SchemaVersion, Arch: *arch, Comment: fileComment, Benchmarks: measured,
			Updated: time.Now().UTC().Format("2006-01-02"), GoVersion: runtime.Version()}
		if *input != "" {
			// External provenance: record the declared toolchain, not ours,
			// and do not claim how the numbers were measured.
			f.GoVersion = *goVersion
			f.Comment = externalFileComment
		}
		out, err := f.Marshal()
		if err != nil {
			return err
		}
		if err := root.WriteFile(name, out, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "wrote %s (%d benchmarks)\n", path, len(measured))
		return nil
	}

	data, err := root.ReadFile(name)
	if err != nil {
		return fmt.Errorf("read baseline: %w (create it with -update)", err)
	}
	base, err := ParseFile(data)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if len(base.Benchmarks) == 0 {
		return fmt.Errorf("%s has no benchmarks yet; record it on %s hardware with -update", path, *arch)
	}
	if base.GoVersion != "" && !SameGoMinor(base.GoVersion, runtime.Version()) {
		fmt.Fprintf(stdout, "warning: baseline recorded with %s, running %s; allocs/op and B/op can shift between Go minors, re-record with the pinned toolchain if this fails\n",
			base.GoVersion, runtime.Version())
	}
	rep := Check(base, measured)
	for _, s := range rep.TimeDrift {
		fmt.Fprintln(stdout, "note (ns/op is trend-only):", s)
	}
	for _, s := range rep.New {
		fmt.Fprintln(stdout, "note: not in the baseline:", s)
	}
	for _, s := range rep.Missing {
		fmt.Fprintln(stdout, "note: not measured:", s)
	}
	for _, v := range rep.Violations {
		fmt.Fprintln(stdout, "REGRESSION:", v)
	}
	if err := rep.Verdict(*input == ""); err != nil {
		return fmt.Errorf("%w (%s)", err, path)
	}
	fmt.Fprintf(stdout, "ok: %d benchmarks within %s\n", rep.Compared, path)
	return nil
}

// gcOffEnv returns environ with GOGC=off and without GOGC or GOMEMLIMIT
// settings of its own.
//
// Unlike scripts/perf/ab.sh (W0-15), the baseline deliberately sets no
// GOMEMLIMIT: it gates absolute allocs/op and B/op only, and with no
// collection at all no sync.Pool is drained mid-run, so those counts are
// exact for every benchmark, large inputs and low iteration counts included.
// A memory limit lets the collector run and drain the pools, which makes
// allocs/op of large-input benchmarks vary from run to run. Its ns/op are
// trend-only and include first-touch page faults; never compare them with
// the A/B gate's timings. An inherited GOMEMLIMIT is dropped for the same
// reason.
func gcOffEnv(environ []string) []string {
	env := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		if strings.HasPrefix(kv, "GOGC=") || strings.HasPrefix(kv, "GOMEMLIMIT=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GOGC=off") // perf:no-gomemlimit (see above)
}

// measure runs every line of the suite file and returns the concatenated
// `go test` output.
func measure(suite, benchtime string, count int, log io.Writer) ([]byte, error) {
	f, err := os.Open(suite)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var all bytes.Buffer
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 {
			return nil, fmt.Errorf("bad suite line %q", line)
		}
		fmt.Fprintf(log, "baseline: %s %s\n", parts[0], parts[1])
		cmd := exec.Command("go", "test", "-run", "^$", "-bench", parts[1], "-benchmem",
			"-benchtime", benchtime, "-count", fmt.Sprint(count), "-cpu", "1", parts[0])
		cmd.Env = gcOffEnv(os.Environ())
		cmd.Stderr = log
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go test %s: %w", parts[0], err)
		}
		all.Write(out)
	}
	return all.Bytes(), sc.Err()
}
