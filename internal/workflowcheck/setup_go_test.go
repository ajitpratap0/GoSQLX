// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package workflowcheck holds tests that keep the CI workflows and the
// composite action in step with the module.
package workflowcheck

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

// moduleRoot is the repository root relative to this package's directory.
const moduleRoot = "../.."

// minorOnly matches a setup-go version given as a bare minor release such as
// '1.27', which setup-go may satisfy from a runner's cached patch release.
var minorOnly = regexp.MustCompile(`^['"]?\d+\.\d+['"]?$`)

// TestSetupGoMinorVersionsCheckLatest requires every actions/setup-go step
// that asks for a bare minor version ('1.27') to set check-latest: true.
// Without it the runner may use an older cached patch release, which fails
// as soon as go.mod's go directive names a newer patch (go 1.27.5 against a
// cached 1.27.4 under GOTOOLCHAIN=local) and builds with a standard library
// missing security fixes.
func TestSetupGoMinorVersionsCheckLatest(t *testing.T) {
	root := os.DirFS(moduleRoot)
	files, err := fs.Glob(root, ".github/workflows/*.yml")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, "action.yml")

	steps := 0
	for _, path := range files {
		b, err := fs.ReadFile(root, path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(b), "\n")
		for i, line := range lines {
			if !strings.Contains(line, "uses: actions/setup-go@") {
				continue
			}
			version, checkLatest := setupGoInputs(lines[i+1:], stepIndent(line))
			if !minorOnly.MatchString(version) {
				continue
			}
			steps++
			if checkLatest != "true" {
				t.Errorf("%s:%d: setup-go asks for go-version %s without check-latest: true", path, i+1, version)
			}
		}
	}
	if steps == 0 {
		t.Fatal("found no setup-go steps with a minor-only go-version; the matcher is broken")
	}
}

// setupGoInputs returns the go-version and check-latest inputs of the step
// whose keys sit at stepIndent. It stops at the first line indented less,
// which starts the next step ("- name:") or leaves the steps list.
func setupGoInputs(rest []string, stepIndent int) (version, checkLatest string) {
	for _, line := range rest {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if indentOf(line) < stepIndent {
			break
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		value, _, _ = strings.Cut(value, " #")
		value = strings.TrimSpace(value)
		switch key {
		case "go-version":
			version = value
		case "check-latest":
			checkLatest = value
		}
	}
	return version, checkLatest
}

// stepIndent is the indentation of a step's keys given its uses: line;
// "- uses:" puts them two columns right of the dash.
func stepIndent(usesLine string) int {
	if strings.HasPrefix(strings.TrimLeft(usesLine, " "), "- ") {
		return indentOf(usesLine) + 2
	}
	return indentOf(usesLine)
}

func indentOf(line string) int {
	return len(line) - len(strings.TrimLeft(line, " "))
}
