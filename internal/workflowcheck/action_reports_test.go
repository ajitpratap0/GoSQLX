// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package workflowcheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type actionStep struct {
	Name string `yaml:"name"`
	ID   string `yaml:"id"`
	If   string `yaml:"if"`
	Run  string `yaml:"run"`
}

func actionSteps(t *testing.T) map[string]actionStep {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(moduleRoot, "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var action struct {
		Runs struct{ Steps []actionStep } `yaml:"runs"`
	}
	if err := yaml.Unmarshal(data, &action); err != nil {
		t.Fatal(err)
	}
	steps := make(map[string]actionStep)
	for _, step := range action.Runs.Steps {
		steps[step.Name] = step
	}
	return steps
}

func TestActionReportConditions(t *testing.T) {
	steps := actionSteps(t)
	for _, name := range []string{"Generate SARIF output", "Upload SARIF to GitHub Code Scanning", "Post PR Comment"} {
		if !strings.Contains(steps[name].If, "!cancelled()") {
			t.Errorf("%s must still run after validation fails, unless cancelled", name)
		}
	}
	comment := steps["Post PR Comment"].If
	for _, outcome := range []string{"success", "failure"} {
		if !strings.Contains(comment, "steps.validate.outcome == '"+outcome+"'") {
			t.Errorf("comment must require an actual validation run (%s), got %s", outcome, comment)
		}
	}
}

// Execute the composite's actual Bash blocks. Only the installed CLI path is
// redirected to a local mock; gh is mocked on PATH, so no request can be sent.
func TestActionReports(t *testing.T) {
	steps := actionSteps(t)
	for _, tc := range []struct {
		name     string
		files    []string
		fail     bool
		validate bool
		compact  bool
		noSARIF  bool
	}{
		{"valid", []string{"valid.sql"}, true, true, false, false},
		{"invalid", []string{"invalid.sql"}, true, true, false, false},
		{"mixed failure", []string{"valid.sql", "invalid.sql"}, true, true, true, false},
		{"mixed tolerated", []string{"valid.sql", "invalid.sql"}, false, true, false, false},
		{"validation disabled", []string{"invalid.sql"}, true, false, false, false},
		{"whitespace and metacharacters", []string{"invalid 'quoted' $(touch injected).sql", "invalid with spaces.sql"}, true, true, false, false},
		{"markdown filename", []string{"invalid `<tag>`.sql"}, true, true, false, false},
		{"compact markdown filename", []string{"invalid `<tag>`.sql"}, true, true, true, false},
		{"SARIF generation failure", []string{"invalid.sql"}, true, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, content string) string {
				t.Helper()
				name = filepath.Join(dir, name)
				if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				return name
			}
			// Executable mocks are private to the owner, including search permission.
			const executableMode = 0o700
			cli := write("mock-cli", `#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if '--output-format' in args:
    with open(os.environ['SARIF_ARGS_FILE'], 'w') as f: json.dump(args, f)
    if os.environ['MOCK_NO_SARIF'] == 'true': sys.exit(1)
    with open(args[args.index('--output-file')+1], 'w') as f: json.dump({'version':'2.1.0','runs':[]}, f)
    sys.exit(1)
print('PRIVATE_SQL_SENTINEL')
sys.exit(1 if 'invalid' in args[-1] else 0)
`)
			gh := write("gh", "#!/usr/bin/env bash\ncat > \"$COMMENT_FILE\"\nprintf '%s\\n' \"$@\" > \"$GH_ARGS_FILE\"\n")
			for _, path := range []string{cli, gh} {
				if err := os.Chmod(path, executableMode); err != nil {
					t.Fatal(err)
				}
			}
			write("gosqlx-files.txt", strings.Join(tc.files, "\n")+"\n")
			write("gosqlx-results.sarif", "PREVIOUS_REPORT")
			out := write("outputs", "")
			summary := write("summary", "")
			env := append(os.Environ(), "RUNNER_TEMP="+dir, "GITHUB_OUTPUT="+out, "GITHUB_STEP_SUMMARY="+summary,
				"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "MOCK_CLI="+cli,
				"COMMENT_FILE="+filepath.Join(dir, "comment"), "GH_ARGS_FILE="+filepath.Join(dir, "gh-args"),
				"SARIF_ARGS_FILE="+filepath.Join(dir, "sarif-args"), "PR_NUMBER=123", "INPUT_CONFIG=",
				"INPUT_DIALECT=mysql", "INPUT_STRICT=true", "INPUT_SHOW_STATS=false", "INPUT_TIMEOUT=5",
				"VALIDATION_TIME=100", "MOCK_NO_SARIF="+map[bool]string{true: "true", false: "false"}[tc.noSARIF],
				"INPUT_FAIL_ON_ERROR="+map[bool]string{true: "true", false: "false"}[tc.fail],
				"INPUT_PR_COMMENT_COMPACT="+map[bool]string{true: "true", false: "false"}[tc.compact])
			run := func(script string) error {
				t.Helper()
				script = strings.ReplaceAll(script, "$HOME/go/bin/gosqlx", "$MOCK_CLI")
				cmd := exec.Command("bash", "-e", "-o", "pipefail", "-c", script)
				cmd.Dir, cmd.Env = dir, env
				output, err := cmd.CombinedOutput()
				if err != nil {
					t.Logf("script output: %s", output)
				}
				return err
			}
			invalid := 0
			for _, name := range tc.files {
				if strings.Contains(name, "invalid") {
					invalid++
				}
			}
			if tc.validate {
				script, err := os.ReadFile(filepath.Join(moduleRoot, "action/scripts/validate.sh"))
				if err != nil {
					t.Fatal(err)
				}
				if err := run(string(script)); (err != nil) != (tc.fail && invalid > 0) {
					t.Fatalf("validation status: %v, invalid=%d fail=%t", err, invalid, tc.fail)
				}
				if err := run(steps["Post PR Comment"].Run); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(filepath.Join(dir, "gosqlx-validation-files.bin"))
				if err != nil {
					t.Fatal(err)
				}
				fields := bytes.Split(data, []byte{0})
				if len(fields) != 2*len(tc.files)+1 {
					t.Fatalf("wrong report size: %q", fields)
				}
				for i, path := range tc.files {
					if string(fields[2*i]) != path || (len(fields[2*i+1]) > 0) != strings.Contains(path, "invalid") {
						t.Fatalf("wrong per-file result for %q: %q", path, fields)
					}
				}
				comment, err := os.ReadFile(filepath.Join(dir, "comment"))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(comment), "PRIVATE_SQL_SENTINEL") {
					t.Fatal("comment leaked SQL output")
				}
				if !tc.compact {
					for label, count := range map[string]int{"Total Files": len(tc.files), "✅ Valid": len(tc.files) - invalid, "❌ Invalid": invalid} {
						if !strings.Contains(string(comment), fmt.Sprintf("| %s | %d |", label, count)) {
							t.Errorf("incorrect %s count: %s", label, comment)
						}
					}
				}
				for _, path := range tc.files {
					if !strings.Contains(path, "invalid") {
						continue
					}
					if strings.Contains(path, "<tag>") {
						if !strings.Contains(string(comment), "invalid &#96;&lt;tag&gt;&#96;.sql") || strings.Contains(string(comment), "<tag>") {
							t.Errorf("filename not escaped: %s", comment)
						}
					} else if !strings.Contains(string(comment), path) {
						t.Errorf("comment missing failed filename %q: %s", path, comment)
					}
				}
			}
			if err := run(steps["Generate SARIF output"].Run); (err != nil) != tc.noSARIF {
				t.Fatalf("SARIF status: %v, want failure=%t", err, tc.noSARIF)
			}
			if tc.noSARIF {
				previous, err := os.ReadFile(filepath.Join(dir, "gosqlx-results.sarif"))
				if err != nil || string(previous) != "PREVIOUS_REPORT" {
					t.Fatalf("previous report changed: %q, %v", previous, err)
				}
				outputs, err := os.ReadFile(out)
				if err != nil || strings.Contains(string(outputs), "sarif-file=") {
					t.Fatalf("failed SARIF advertised an upload: %q, %v", outputs, err)
				}
			}
			data, err := os.ReadFile(filepath.Join(dir, "sarif-args"))
			if err != nil {
				t.Fatal(err)
			}
			var args []string
			if err := json.Unmarshal(data, &args); err != nil {
				t.Fatal(err)
			}
			if len(args) < len(tc.files) || strings.Join(args[len(args)-len(tc.files):], "\n") != strings.Join(tc.files, "\n") {
				t.Fatalf("SARIF filename boundaries changed: %q", args)
			}
			if _, err := os.Stat(filepath.Join(dir, "injected")); !os.IsNotExist(err) {
				t.Fatal("filename executed as shell code")
			}
			if !tc.validate {
				if _, err := os.Stat(filepath.Join(dir, "comment")); !os.IsNotExist(err) {
					t.Fatal("validation-disabled run generated a comment")
				}
			}
		})
	}
}
