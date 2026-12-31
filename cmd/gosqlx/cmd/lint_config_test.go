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

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lintProject creates files in a new directory and makes it the current one.
func lintProject(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GOSQLX_CONFIG", "")
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
}

func TestLintUsesProjectSettings(t *testing.T) {
	long := "SELECT '" + strings.Repeat("x", 100) + "'\n"
	for _, tc := range []struct {
		name, settings, sql string
		args                []string
		want, not           []string
	}{
		{"disabled rule", "rules: {L007: {enabled: false}}", "select 1\n", nil, nil, []string{"L007"}},
		{"enabled rule", "rules: {L016: {enabled: true}}", "SELECT * FROM t\n", nil, []string{"[L016]"}, nil},
		{"severity", "rules: {L007: {severity: error}}", "select 1\n", nil, []string{"error"}, nil},
		{"parameter", "rules: {L005: {params: {max_length: 120}}}", long, nil, nil, []string{"L005"}},
		{"a flag wins over a parameter", "rules: {L005: {params: {max_length: 120}}}", long, []string{"--max-length", "90"}, []string{"[L005]"}, nil},
		{"full profile without one rule", "rules: {L016: {enabled: false}}", "SELECT * FROM t\n", []string{"--profile", "full"}, nil, []string{"L016"}},
		{"unknown key", "rules: {L005: {params: {length: 9}}}", "SELECT 1\n", nil, []string{`unknown parameter "length"`}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lintProject(t, map[string]string{".gosqlx.yml": tc.settings, "q.sql": tc.sql})
			for _, args := range [][]string{append([]string{"lint", "q.sql"}, tc.args...), append([]string{"lint", tc.sql}, tc.args...)} {
				res := runCLI(t, nil, args...)
				out := res.stdout + res.stderr
				for _, want := range tc.want {
					if !strings.Contains(out, want) {
						t.Errorf("%q: output lacks %q:\n%s", args, want, out)
					}
				}
				for _, not := range tc.not {
					if strings.Contains(out, not) {
						t.Errorf("%q: output has %q:\n%s", args, not, out)
					}
				}
			}
		})
	}
}

func TestLintRejectsBadParameter(t *testing.T) {
	lintProject(t, map[string]string{".gosqlx.yml": "rules: {L005: {params: {max_length: wide}}}", "q.sql": "SELECT 1\n"})
	if res := runCLI(t, nil, "lint", "q.sql"); res.err == nil || !strings.Contains(res.err.Error()+res.stderr, "max_length") {
		t.Errorf("err = %v, want one about max_length", res.err)
	}
}

func TestLintSkipsIgnoredFiles(t *testing.T) {
	lintProject(t, map[string]string{
		".gosqlx.yml":        "ignore: ['migrations/*.sql']",
		"migrations/old.sql": "select 1\n",
		"q.sql":              "SELECT 1\n",
	})
	for _, args := range [][]string{{"-r", "."}, {"q.sql", "migrations/old.sql"}, {"migrations/old.sql"}} {
		res := runCLI(t, nil, append([]string{"lint", "--auto-fix"}, args...)...)
		if res.err != nil || strings.Contains(res.stdout, "L007") || !strings.Contains(res.stdout, "Skipped by the ignore setting: 1 file") {
			t.Errorf("%q: err %v, output:\n%s", args, res.err, res.stdout)
		}
	}
	if got, err := os.ReadFile("migrations/old.sql"); err != nil || string(got) != "select 1\n" {
		t.Errorf("ignored file is now %q, %v", got, err)
	}
}

func TestLintIgnoreComments(t *testing.T) {
	const sql = "select 1; -- gosqlx:ignore L007\nselect 2;\n"
	lintProject(t, map[string]string{"q.sql": sql})
	res := runCLI(t, nil, "lint", "--fail-on-warn", "q.sql")
	if !strings.Contains(res.stdout, "Silenced by comments: 1") || strings.Count(res.stdout, "[L007]") != 1 {
		t.Errorf("output:\n%s", res.stdout)
	}
	if res := runCLI(t, nil, "lint", "--auto-fix", "q.sql"); res.err != nil {
		t.Fatal(res.err)
	}
	got, err := os.ReadFile("q.sql")
	if want := "select 1; -- gosqlx:ignore L007\nSELECT 2;\n"; err != nil || string(got) != want {
		t.Errorf("fixed file = %q, %v; want %q", got, err, want)
	}
	if res := runCLI(t, nil, "lint", "--fail-on-warn", "q.sql"); res.err != nil {
		t.Errorf("a silenced finding fails the run: %v", res.err)
	}
}
