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
	"strings"
	"testing"
)

// lintExitCases are the inputs of the lint exit-code matrix. Each SQL text is
// given byte for byte as a file, as an inline argument and on stdin.
var lintExitCases = []struct {
	name string
	sql  string
	// fail is the expected failure without --fail-on-warn, failOnWarn with it.
	fail, failOnWarn bool
	// output is text the report must contain in every mode ("" for none).
	output string
}{
	{name: "clean", sql: "SELECT id FROM users"},
	// L007 (keyword case) is a warning.
	{name: "warning", sql: "SELECT id from users", failOnWarn: true, output: "L007"},
	// L010 (redundant whitespace) is info: it never fails the run.
	{name: "info", sql: "SELECT  id FROM users", output: "L010"},
	// L002 (mixed indentation) is an error.
	{name: "error", sql: "SELECT id\n \tFROM users", fail: true, failOnWarn: true, output: "L002"},
	{name: "parse error", sql: "SELEC id FROM users", fail: true, failOnWarn: true, output: "E2002"},
	{name: "empty", sql: ""},
	// Blank lines with spaces: L001 and L003 warnings, the same in every mode.
	{name: "blank", sql: "\n  \n", failOnWarn: true, output: "L001"},
	// A "--" comment would be read as a flag on the command line.
	{name: "comment only", sql: "/* nothing here */"},
}

// TestLintExitCodeSameForEveryInputMode pins the lint exit rule (#1051): for
// the same SQL, a file, an inline argument and stdin give the same exit
// status. Error-severity violations and SQL that does not parse fail the run;
// warnings fail it only with --fail-on-warn; info never does.
func TestLintExitCodeSameForEveryInputMode(t *testing.T) {
	inDir(t, t.TempDir())
	for _, tc := range lintExitCases {
		for _, failOnWarn := range []bool{false, true} {
			want := tc.fail
			var flags []string
			if failOnWarn {
				want = tc.failOnWarn
				flags = []string{"--fail-on-warn"}
			}
			path := writeTemp(t, "q.sql", tc.sql)
			modes := []struct {
				name  string
				stdin *string
				args  []string
			}{
				{"file", nil, append([]string{"lint", path}, flags...)},
				{"inline", nil, append([]string{"lint", tc.sql}, flags...)},
				{"stdin", new(tc.sql), append([]string{"lint"}, flags...)},
				{"stdin -", new(tc.sql), append([]string{"lint", "-"}, flags...)},
			}
			for _, m := range modes {
				t.Run(tc.name+"/"+m.name+"/fail-on-warn="+boolText(failOnWarn), func(t *testing.T) {
					res := runCLI(t, m.stdin, m.args...)
					if got := res.err != nil; got != want {
						t.Fatalf("failed = %v (err %v), want %v\nstdout:\n%s", got, res.err, want, res.stdout)
					}
					if tc.output != "" && !strings.Contains(res.stdout, tc.output) {
						t.Errorf("report lacks %q:\n%s", tc.output, res.stdout)
					}
				})
			}
		}
	}
}

// A file run with several files fails when any file fails under the same rule.
func TestLintExitCodeForSeveralFiles(t *testing.T) {
	inDir(t, t.TempDir())
	clean := writeTemp(t, "a.sql", "SELECT id FROM users")
	warn := writeTemp(t, "b.sql", "SELECT id from users")
	bad := writeTemp(t, "c.sql", "SELECT id\n \tFROM users")
	if res := runCLI(t, nil, "lint", clean, warn); res.err != nil {
		t.Errorf("clean + warning file: %v", res.err)
	}
	if res := runCLI(t, nil, "lint", "--fail-on-warn", clean, warn); res.err == nil {
		t.Errorf("clean + warning file with --fail-on-warn: no error")
	}
	if res := runCLI(t, nil, "lint", clean, warn, bad); res.err == nil {
		t.Errorf("clean + warning + error file: no error")
	}
}

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
