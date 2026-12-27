// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package workflowcheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Replace only the CLI command. The stub records argument boundaries
// and simulates a lint failure, or a CLI that predates --profile.
func TestActionLintProfiles(t *testing.T) {
	step := actionSteps(t)["Run SQL linting"]
	if step.Env["INPUT_LINT_PROFILE"] != "${{ inputs.lint-profile }}" || strings.Contains(step.Run, "${{") {
		t.Error("lint-profile must reach Bash through the step environment")
	}
	const cli = `mock_gosqlx() {
  if [[ "$OLD_CLI" == true && "$*" == *--profile* ]]; then return 1; fi
  if [[ "$*" == *--help* ]]; then return 0; fi
  printf '%s\n' "$@" >> args
  return 1
}
`
	script := cli + strings.ReplaceAll(step.Run, `"$HOME/go/bin/gosqlx"`, "mock_gosqlx")
	const base = "lint\n--dialect\nmysql\n"
	const file = "query with spaces.sql\n"
	for _, tc := range []struct {
		name, profile, severity string
		old, fail               bool
		args, message           string
		exit                    int
	}{
		{"legacy core", "core", "error", true, true, base + file, "::error::1 file(s) failed lint", 1},
		{"advisory core", "core", "warning", false, false, base + "--fail-on-warn\n" + file, "::warning::1 file(s) failed lint", 0},
		{"strict full", "full", "warning", false, true, base + "--fail-on-warn\n--profile\nfull\n" + file, "::error::1 file(s) failed lint", 1},
		{"advisory full", "full", "error", false, false, base + "--profile\nfull\n" + file, "::warning::1 file(s) failed lint", 0},
		{"info full", "full", "info", false, true, base + "--fail-on-warn\n--profile\nfull\n" + file, "::notice::Info-severity", 1},
		{"legacy full", "full", "warning", true, false, "", "::error::lint-profile full requires", 1},
		{"empty", "", "error", false, false, "", "::error::Invalid lint-profile", 1},
		{"case", "FULL", "warning", false, true, "", "::error::Invalid lint-profile", 1},
		{"unsafe", "$(touch injected)\n::notice::INJECTED", "error", false, false, "", "::error::Invalid lint-profile", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			reports, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := reports.Close(); err != nil {
					t.Error(err)
				}
			})
			if err := os.WriteFile(filepath.Join(dir, "gosqlx-files.txt"), []byte(file), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-e", "-o", "pipefail", "-c", script)
			cmd.Dir = dir
			cmd.Env = []string{"HOME=" + dir, "RUNNER_TEMP=" + dir, "GITHUB_OUTPUT=outputs", "GITHUB_STEP_SUMMARY=summary",
				"INPUT_LINT_PROFILE=" + tc.profile, "INPUT_DIALECT=mysql", "INPUT_RULES=L001", "INPUT_SEVERITY=" + tc.severity,
				"INPUT_FAIL_ON_ERROR=" + strconv.FormatBool(tc.fail), "OLD_CLI=" + strconv.FormatBool(tc.old)}
			output, err := cmd.CombinedOutput()
			log := string(output)
			if cmd.ProcessState.ExitCode() != tc.exit || !strings.Contains(log, tc.message) || strings.Contains(log, "INJECTED") {
				t.Fatalf("unexpected lint result %v: %s", err, log)
			}
			if _, err := os.Stat(filepath.Join(dir, "injected")); !os.IsNotExist(err) {
				t.Fatal("profile executed as code")
			}
			if tc.args == "" {
				for _, f := range []string{"args", "outputs", "summary"} {
					if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
						t.Errorf("configuration failure wrote %s", f)
					}
				}
				return
			}
			if !strings.Contains(log, "::warning::The rules input is not used") {
				t.Error("missing rules compatibility warning")
			}
			read := func(name string) string {
				t.Helper()
				data, err := reports.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				return string(data)
			}
			if got := read("args"); got != tc.args {
				t.Errorf("got arguments %q, want %q", got, tc.args)
			}
			if got := read("outputs"); got != "lint-failed-files=1\n" {
				t.Errorf("unexpected outputs: %q", got)
			}
			summary := read("summary")
			if !strings.Contains(summary, "Lint profile: "+tc.profile) ||
				!strings.Contains(summary, "Files failing lint (severity "+tc.severity+"): 1") {
				t.Errorf("unexpected summary: %q", summary)
			}
		})
	}
}
