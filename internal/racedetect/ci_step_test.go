// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package racedetect

import (
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// moduleRoot is the repository root relative to this package's directory.
const moduleRoot = "../.."

// fullRunScript runs, without -race, the packages whose race runs sample or
// skip work. Paths here are relative to moduleRoot.
const fullRunScript = "scripts/race-sampled-full.sh"

// fullRunWorkflows must each run fullRunScript: the Tests workflow on every
// change and the Release workflow before tagging a release.
var fullRunWorkflows = []string{
	".github/workflows/test.yml",
	".github/workflows/release.yml",
}

// raceReduced matches test code that checks less under -race: corpus
// sampling through this package, and timing ratios, which
// scaletest.AssertLinearGrowth measures only without the race detector.
var raceReduced = regexp.MustCompile(`"github\.com/ajitpratap0/GoSQLX/internal/racedetect"|scaletest\.AssertLinearGrowth\(`)

// scriptPackage matches one entry of the script's packages array.
var scriptPackage = regexp.MustCompile(`(?m)^\s+\./(\S+)\s*$`)

// TestRaceReducedPackagesRunWithoutRaceInCI keeps the full non-race run in
// step with the code: every package whose tests sample or skip work under
// -race must be listed in scripts/race-sampled-full.sh, and both the Tests
// and Release workflows must run that script, or that work is never checked
// (the race shards and the Windows and macOS Test jobs run with -race; the
// Linux Test job, which measures coverage, runs only ./pkg).
func TestRaceReducedPackagesRunWithoutRaceInCI(t *testing.T) {
	root := os.DirFS(moduleRoot)
	script, err := fs.ReadFile(root, fullRunScript)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, m := range scriptPackage.FindAllStringSubmatch(string(script), -1) {
		listed[m[1]] = true
	}
	if len(listed) == 0 {
		t.Fatalf("%s lists no packages", fullRunScript)
	}
	for _, wf := range fullRunWorkflows {
		b, err := fs.ReadFile(root, wf)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "bash "+fullRunScript) {
			t.Errorf("%s does not run %s", wf, fullRunScript)
		}
	}

	need := map[string]bool{}
	err = fs.WalkDir(root, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != "." && (strings.HasPrefix(name, ".") || name == "testdata" || name == "node_modules") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		dir := path[:max(strings.LastIndex(path, "/"), 0)]
		// This package and the helper's own tests exercise the gates themselves.
		if dir == "internal/racedetect" {
			return nil
		}
		b, err := fs.ReadFile(root, path)
		if err != nil {
			return err
		}
		if raceReduced.Match(b) {
			need[dir] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(need) == 0 {
		t.Fatal("found no package that samples under -race; is the module root right?")
	}
	var missing []string
	for dir := range need {
		if !listed[dir] {
			missing = append(missing, "./"+dir)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("packages that sample or skip work under -race are missing from %s: %s",
			fullRunScript, strings.Join(missing, " "))
	}
}
