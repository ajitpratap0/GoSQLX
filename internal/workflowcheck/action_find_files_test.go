// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package workflowcheck

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Run find-files.sh as the composite step does: from the working directory.
func TestActionFindFiles(t *testing.T) {
	script, err := fs.ReadFile(os.DirFS(moduleRoot), "action/scripts/find-files.sh")
	if err != nil {
		t.Fatal(err)
	}
	files := []string{
		"top.sql", "a/one.sql", "a/deep/two.sql", "b/three.sql", "c/four.sql",
		"sql/mig/m1.sql", "sql/x/mig/m2.sql", "sql/x/y/mig/m3.sql", "sql/x/other.sql",
		"with space/five.sql", "page/[id].sql", "a/notes.txt",
	}
	for _, tc := range []struct {
		name    string
		dir     string // working-directory input, relative to the workspace
		pattern string
		want    []string // paths relative to dir
		warn    []string // entries reported as matching nothing
	}{
		{name: "relative working directory", dir: "a", pattern: "**/*.sql", want: []string{"deep/two.sql", "one.sql"}},
		{name: "current directory only", pattern: "*.sql", want: []string{"top.sql"}},
		{name: "base and name", pattern: "a/**/*.sql", want: []string{"a/deep/two.sql", "a/one.sql"}},
		{name: "space separated", pattern: "a/one.sql b/three.sql", want: []string{"a/one.sql", "b/three.sql"}},
		{name: "newline separated", pattern: "a/one.sql\nb/*.sql\r\n\n  c/four.sql\n", want: []string{"a/one.sql", "b/three.sql", "c/four.sql"}},
		{name: "space separated globs", pattern: "b/*.sql c/**/*.sql", want: []string{"b/three.sql", "c/four.sql"}},
		{name: "braces", pattern: "{b,c}/**/*.sql", want: []string{"b/three.sql", "c/four.sql"}},
		{name: "nested braces", pattern: "{b,{c,a/deep}}/*.sql", want: []string{"a/deep/two.sql", "b/three.sql", "c/four.sql"}},
		{name: "directories between", pattern: "sql/**/mig/*.sql", want: []string{"sql/mig/m1.sql", "sql/x/mig/m2.sql", "sql/x/y/mig/m3.sql"}},
		{name: "leading globstar", pattern: "**/mig/m1.sql", want: []string{"sql/mig/m1.sql"}},
		{name: "path with space", pattern: "with space/*.sql", want: []string{"with space/five.sql"}},
		{name: "literal brackets", pattern: "page/[id].sql", want: []string{"page/[id].sql"}},
		{name: "leading dot slash", pattern: "./a/*.sql", want: []string{"a/deep/two.sql", "a/one.sql"}},
		{name: "duplicates", pattern: "b/three.sql b/*.sql", want: []string{"b/three.sql"}},
		{name: "one entry matches nothing", pattern: "b/three.sql gone.sql", want: []string{"b/three.sql"}, warn: []string{"gone.sql"}},
		{name: "nothing", pattern: "nope/**/*.sql", warn: []string{"nope/**/*.sql"}},
		{name: "outside the working directory", dir: "a", pattern: "../top.sql", warn: []string{"../top.sql"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range files {
				path := filepath.Join(workspace, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("SELECT 1"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			temp := t.TempDir()
			output := filepath.Join(temp, "outputs")
			cmd := exec.Command("bash", "-c", string(script))
			cmd.Dir = filepath.Join(workspace, tc.dir)
			cmd.Env = append(os.Environ(), "INPUT_FILES="+tc.pattern, "INPUT_WORKING_DIRECTORY="+tc.dir, "RUNNER_TEMP="+temp,
				"GITHUB_OUTPUT="+output, "GITHUB_WORKSPACE="+workspace, "GIT_CEILING_DIRECTORIES="+filepath.Dir(workspace))
			log, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, log)
			}
			var got []string
			if list, err := os.ReadFile(filepath.Join(temp, "gosqlx-files.txt")); err == nil {
				for line := range strings.Lines(string(list)) {
					got = append(got, strings.TrimPrefix(strings.TrimSuffix(line, "\n"), "./"))
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("files = %q, want %q\n%s", got, tc.want, log)
			}
			var warned []string
			for line := range strings.Lines(string(log)) {
				if entry, ok := strings.CutPrefix(line, "::warning::No SQL files matched pattern: "); ok {
					warned = append(warned, strings.TrimSuffix(entry, "\n"))
				}
			}
			if !slices.Equal(warned, tc.warn) {
				t.Errorf("warnings = %q, want %q", warned, tc.warn)
			}
		})
	}

	// Shell metacharacters in the input are still refused.
	for _, pattern := range []string{"a.sql; touch injected", "$(touch injected)", "`touch injected`", "a | b", "a\nb & c"} {
		dir := t.TempDir()
		cmd := exec.Command("bash", "-c", string(script))
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "INPUT_FILES="+pattern, "GITHUB_WORKSPACE="+dir, "RUNNER_TEMP="+dir, "GITHUB_OUTPUT="+filepath.Join(dir, "outputs"), "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
		if log, err := cmd.CombinedOutput(); err == nil {
			t.Errorf("%q accepted:\n%s", pattern, log)
		}
		if _, err := os.Stat(filepath.Join(dir, "injected")); !os.IsNotExist(err) {
			t.Fatalf("%q was executed", pattern)
		}
	}
}
