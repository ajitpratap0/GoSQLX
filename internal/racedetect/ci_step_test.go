// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package racedetect

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// nonRaceStep is the CI step that runs, without -race, the packages whose
// race runs sample or skip work.
const nonRaceStep = "Race-sampled tests (full, no race)"

// raceReduced matches test code that checks less under -race: corpus
// sampling through this package, and timing ratios, which
// scaletest.AssertLinearGrowth measures only without the race detector.
var raceReduced = regexp.MustCompile(`"github\.com/ajitpratap0/GoSQLX/internal/racedetect"|scaletest\.AssertLinearGrowth\(`)

// TestRaceReducedPackagesRunWithoutRaceInCI keeps the CI step that restores
// full coverage in step with the code: every package whose tests sample or
// skip work under -race must be listed in it, or that work is never checked
// in CI (the Test jobs and race shards all run with -race).
func TestRaceReducedPackagesRunWithoutRaceInCI(t *testing.T) {
	root := filepath.Join("..", "..")
	wf, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "test.yml"))
	if err != nil {
		t.Fatal(err)
	}
	step := stepRun(t, string(wf), nonRaceStep)
	listed := map[string]bool{}
	for _, f := range strings.Fields(step) {
		if strings.HasPrefix(f, "./") {
			listed[strings.TrimPrefix(f, "./")] = true
		}
	}

	need := map[string]bool{}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		dir, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		dir = filepath.ToSlash(dir)
		// This package and the helper's own tests exercise the gates themselves.
		if dir == "internal/racedetect" {
			return nil
		}
		b, err := os.ReadFile(path)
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
		t.Errorf("packages that sample or skip work under -race are missing from the %q step of .github/workflows/test.yml: %s",
			nonRaceStep, strings.Join(missing, " "))
	}
}

// stepRun returns the run command of the named step of a workflow, including
// a folded (>-) multi-line command.
func stepRun(t *testing.T, workflow, name string) string {
	t.Helper()
	lines := strings.Split(workflow, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) != "- name: "+name {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		var run []string
		inRun := false
		for _, l := range lines[i+1:] {
			trimmed := strings.TrimSpace(l)
			lineIndent := len(l) - len(strings.TrimLeft(l, " "))
			if trimmed != "" && lineIndent <= indent {
				break // next step
			}
			if rest, ok := strings.CutPrefix(trimmed, "run:"); ok {
				inRun = true
				run = append(run, rest)
				continue
			}
			if inRun {
				if trimmed != "" && lineIndent <= indent+2 && strings.Contains(trimmed, ":") {
					break // next key of the same step
				}
				run = append(run, trimmed)
			}
		}
		if len(run) == 0 {
			t.Fatalf("step %q has no run command", name)
		}
		return strings.Join(run, " ")
	}
	t.Fatalf("workflow has no step %q", name)
	return ""
}
