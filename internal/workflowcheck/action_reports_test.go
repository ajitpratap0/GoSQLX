// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package workflowcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type actionStep struct {
	Name string            `yaml:"name"`
	ID   string            `yaml:"id"`
	If   string            `yaml:"if"`
	Run  string            `yaml:"run"`
	Env  map[string]string `yaml:"env"`
}

func actionSteps(t *testing.T) map[string]actionStep {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS(moduleRoot), "action.yml")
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

// Limit PATH to the tools the scripts need. Even if a command bypasses the
// gh shell function, it cannot find a real gh binary.
func reportTools(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	for _, name := range []string{"go", "python3", "awk", "cat", "mktemp", "mv", "rm", "touch", "timeout", "gtimeout"} {
		path, err := exec.LookPath(name)
		if errors.Is(err, exec.ErrNotFound) && (name == "timeout" || name == "gtimeout") {
			continue // validate.sh also supports hosts without timeout.
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	return bin
}

// Execute the composite's actual Bash blocks with local CLI and gh mocks.
func TestActionReports(t *testing.T) {
	steps := actionSteps(t)
	bin := reportTools(t)
	validation, err := fs.ReadFile(os.DirFS(moduleRoot), "action/scripts/validate.sh")
	if err != nil {
		t.Fatal(err)
	}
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
		{"annotation metacharacters", []string{"invalid 100%, a:b.sql"}, true, true, false, false},
		{"markdown filename", []string{"invalid `<tag>`.sql"}, true, true, false, false},
		{"compact markdown filename", []string{"invalid `<tag>`.sql"}, true, true, true, false},
		{"SARIF generation failure", []string{"invalid.sql"}, true, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			reports := os.DirFS(dir)
			write := func(name, content string) string {
				t.Helper()
				name = filepath.Join(dir, name)
				if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				return name
			}
			// timeout requires an external command, so invoke Python directly.
			cli := write("mock-cli.py", `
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
			const mockGH = `gh() {
  cat > "$COMMENT_FILE"
  printf '%s\n' "$@" > "$GH_ARGS_FILE"
}
readonly -f gh
`
			write("gosqlx-files.txt", strings.Join(tc.files, "\n")+"\n")
			write("gosqlx-results.sarif", "PREVIOUS_REPORT")
			out := write("outputs", "")
			summary := write("summary", "")
			env := []string{"RUNNER_TEMP=" + dir, "GITHUB_OUTPUT=" + out, "GITHUB_STEP_SUMMARY=" + summary,
				"PATH=" + bin, "MOCK_CLI=" + cli, "HOME=" + os.Getenv("HOME"), "GOCACHE=" + os.Getenv("GOCACHE"),
				"GOTOOLCHAIN=local",
				"COMMENT_FILE=" + filepath.Join(dir, "comment"), "GH_ARGS_FILE=" + filepath.Join(dir, "gh-args"),
				"SARIF_ARGS_FILE=" + filepath.Join(dir, "sarif-args"), "PR_NUMBER=123", "INPUT_CONFIG=",
				"INPUT_DIALECT=mysql", "INPUT_STRICT=true", "INPUT_SHOW_STATS=false", "INPUT_TIMEOUT=5",
				"VALIDATION_TIME=100", "MOCK_NO_SARIF=" + map[bool]string{true: "true", false: "false"}[tc.noSARIF],
				"INPUT_FAIL_ON_ERROR=" + map[bool]string{true: "true", false: "false"}[tc.fail],
				"INPUT_PR_COMMENT_COMPACT=" + map[bool]string{true: "true", false: "false"}[tc.compact]}
			var log []byte
			run := func(script string) error {
				t.Helper()
				script = strings.ReplaceAll(script, `"$HOME/go/bin/gosqlx"`, `python3 "$MOCK_CLI"`)
				cmd := exec.Command("bash", "-e", "-o", "pipefail", "-c", mockGH+script)
				cmd.Dir, cmd.Env = dir, env
				output, err := cmd.CombinedOutput()
				log = output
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
				if err := run(string(validation)); (err != nil) != (tc.fail && invalid > 0) {
					t.Fatalf("validation status: %v, invalid=%d fail=%t", err, invalid, tc.fail)
				}
				for _, path := range tc.files {
					if !strings.Contains(path, "invalid") {
						continue
					}
					// Escaped the way GitHub reads a workflow command property.
					want := strings.NewReplacer("%", "%25", ":", "%3A", ",", "%2C").Replace(path)
					if want := "::error file=" + want + "::SQL validation failed\n"; !strings.Contains(string(log), want) {
						t.Errorf("no annotation %q in %q", want, log)
					}
				}
				if err := run(steps["Post PR Comment"].Run); err != nil {
					t.Fatal(err)
				}
				data, err := fs.ReadFile(reports, "gosqlx-validation-files.bin")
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
				comment, err := fs.ReadFile(reports, "comment")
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
				previous, err := fs.ReadFile(reports, "gosqlx-results.sarif")
				if err != nil || string(previous) != "PREVIOUS_REPORT" {
					t.Fatalf("previous report changed: %q, %v", previous, err)
				}
				outputs, err := fs.ReadFile(reports, "outputs")
				if err != nil || strings.Contains(string(outputs), "sarif-file=") {
					t.Fatalf("failed SARIF advertised an upload: %q, %v", outputs, err)
				}
			}
			data, err := fs.ReadFile(reports, "sarif-args")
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
