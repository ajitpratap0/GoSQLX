// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package actioncmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	lintconfig "github.com/ajitpratap0/GoSQLX/pkg/linter/config"
)

func writeTempSQL(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.sql")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLintFile_FilterSpecificRule(t *testing.T) {
	// Trailing whitespace triggers L001; lowercase keyword triggers L007.
	path := writeTempSQL(t, "select 1; \n")

	violations := lintFile(path, newLinter(&lintconfig.Config{}, []string{"L001"}), 0)
	if len(violations) == 0 {
		t.Fatal("expected at least one L001 violation for trailing whitespace")
	}
	for _, v := range violations {
		if !strings.Contains(v.Message, "L001") {
			t.Errorf("expected only L001 violations, got: %s", v.Message)
		}
	}
}

func TestLintFile_EmptyRulesRunsAll(t *testing.T) {
	// Trailing whitespace (L001) + lowercase keyword (L007).
	path := writeTempSQL(t, "select 1; \n")

	violations := lintFile(path, newLinter(&lintconfig.Config{}, nil), 0)
	ruleIDs := make(map[string]bool)
	for _, v := range violations {
		if i := strings.Index(v.Message, "["); i >= 0 {
			if j := strings.Index(v.Message[i:], "]"); j > 0 {
				ruleIDs[v.Message[i+1:i+j]] = true
			}
		}
	}
	if len(ruleIDs) < 2 {
		t.Errorf("expected violations from multiple rules, got: %v", ruleIDs)
	}
}

func TestLintFile_InvalidRuleIgnored(t *testing.T) {
	path := writeTempSQL(t, "SELECT 1;\n")

	violations := lintFile(path, newLinter(&lintconfig.Config{}, []string{"INVALID_RULE"}), 0)
	if len(violations) != 0 {
		t.Errorf("expected no violations for invalid rule, got %d", len(violations))
	}
}

func TestAction_UsesLintSettings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GOSQLX_CONFIG", "")
	for _, env := range []string{"SQL_FILES", "RULES", "SEVERITY", "CONFIG", "TIMEOUT", "GITHUB_STEP_SUMMARY"} {
		t.Setenv(env, "")
	}
	for name, content := range map[string]string{
		".gosqlx.yml": "rules: {L007: {enabled: false}, L016: {severity: error}}\nignore: ['old/*.sql']\n",
		"q.sql":       "select * FROM t WHERE id = 1;\n",
		"old/q.sql":   "select 1; \n",
	} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	for rules, wantErr := range map[string]bool{"": false, "L007": true, "L016": true} {
		cmd := NewCmd()
		cmd.SetArgs([]string{"--rules", rules})
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		if err := cmd.Execute(); (err != nil) != wantErr {
			t.Errorf("rules %q: err = %v, want one: %v", rules, err, wantErr)
		}
	}
}
