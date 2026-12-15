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
	"encoding/json"
	"strings"
	"testing"
)

// The same input gives the same verdict whether it is inline, in a file or
// on stdin (#1051): input with no statements is valid everywhere.
func TestCLI_ValidateNoStatementsSameForEverySource(t *testing.T) {
	inDir(t, t.TempDir())
	for _, sql := range []string{";", " ; ;", "/* c */ ;"} {
		path := writeTemp(t, "none.sql", sql)
		sources := []struct {
			name  string
			stdin *string
			args  []string
		}{
			{"inline", nil, []string{"validate", sql}},
			{"inline strict", nil, []string{"validate", "--strict", sql}},
			{"inline json", nil, []string{"validate", "-f", "json", sql}},
			{"file", nil, []string{"validate", path}},
			{"stdin", new(sql), []string{"validate"}},
		}
		for _, src := range sources {
			res := runCLI(t, src.stdin, src.args...)
			if res.err != nil {
				t.Errorf("%s %q: %v\n%s%s", src.name, sql, res.err, res.stdout, res.stderr)
			}
		}
	}
	// Inline text output keeps its form.
	if res := runCLI(t, nil, "validate", ";"); res.err != nil || strings.TrimSpace(res.stdout) != "✅ Valid SQL" {
		t.Errorf("validate ';' = %q, %v; want ✅ Valid SQL", res.stdout, res.err)
	}
	// Invalid inline SQL still fails, with the parser's position.
	res := runCLI(t, nil, "validate", "SELECT FROM WHERE")
	if res.err == nil || !strings.Contains(res.stderr, "Invalid SQL") || !strings.Contains(res.stderr, "line 1, column 8") {
		t.Errorf("validate of invalid inline SQL: err=%v stderr=%q", res.err, res.stderr)
	}
	// A lexical error carries the tokenizer's code, as for a file or stdin.
	inline := runCLI(t, nil, "validate", "SELECT 'abc")
	stdin := runCLI(t, new("SELECT 'abc"), "validate")
	if !strings.Contains(inline.stderr, "Invalid SQL: Error E1002 at line 1, column 8") || !strings.Contains(stdin.stderr, "Error E1002 at line 1, column 8") {
		t.Errorf("lexical error: inline %q, stdin %q", inline.stderr, stdin.stderr)
	}
}

// analyze and parse read stdin and inline SQL as written, so error positions
// match the input, as for validate, format and lint (#1051).
func TestCLI_ParseAndAnalyzeKeepInputPositions(t *testing.T) {
	inDir(t, t.TempDir())
	const sql = "\n\n  SELECT FROM WHERE"
	const want = "line 3, column 10"
	for _, c := range []string{"parse", "analyze", "validate", "format", "lint"} {
		res := runCLI(t, new(sql), c)
		if got := errString(res.err) + res.stdout + res.stderr; !strings.Contains(got, want) {
			t.Errorf("%s of stdin: %q, want %q", c, got, want)
		}
		res = runCLI(t, nil, c, sql)
		if got := errString(res.err) + res.stdout + res.stderr; !strings.Contains(got, want) {
			t.Errorf("%s of inline SQL: %q, want %q", c, got, want)
		}
	}
}

// Zero-byte stdin is input with no statements, like an empty file (#1051).
func TestCLI_ZeroByteStdinIsEmptyInput(t *testing.T) {
	inDir(t, t.TempDir())
	empty := writeTemp(t, "empty.sql", "")
	for _, c := range []string{"validate", "format", "parse", "analyze", "lint"} {
		stdinRes := runCLI(t, new(""), c)
		if stdinRes.err != nil {
			t.Errorf("%s of zero-byte stdin: %v\n%s%s", c, stdinRes.err, stdinRes.stdout, stdinRes.stderr)
		}
		if fileRes := runCLI(t, nil, c, empty); fileRes.err != nil {
			t.Errorf("%s of an empty file: %v", c, fileRes.err)
		}
	}
	if res := runCLI(t, new(""), "format"); res.err != nil || res.stdout != "" {
		t.Errorf("format of zero-byte stdin = %q, %v; want empty output", res.stdout, res.err)
	}
	if res := runCLI(t, new(""), "validate"); !strings.Contains(res.stdout, "Valid SQL") {
		t.Errorf("validate of zero-byte stdin = %q", res.stdout)
	}
	for _, src := range []struct {
		stdin *string
		args  []string
	}{{new(""), []string{"highlight"}}, {nil, []string{"highlight", empty}}} {
		if res := runCLI(t, src.stdin, src.args...); res.err != nil || strings.TrimSpace(res.stdout) != "" {
			t.Errorf("%v of empty input = %q, %v; want empty output", src.args, res.stdout, res.err)
		}
	}
}

// An empty or blank inline argument is input with no statements, as an empty
// file or zero-byte stdin is (#1051): every command gives the same verdict
// and output from all three sources.
func TestCLI_BlankInlineArgumentIsEmptyInput(t *testing.T) {
	inDir(t, t.TempDir())
	for _, sql := range []string{"", "   ", "\n\t"} {
		path := writeTemp(t, "blank.sql", sql)
		for _, c := range []string{"validate", "format", "parse", "analyze", "lint", "highlight"} {
			inline := runCLI(t, nil, c, sql)
			file := runCLI(t, nil, c, path)
			stdin := runCLI(t, new(sql), c)
			if c == "lint" && sql != "" {
				// lint flags whitespace-only lines (L001, L003) from every
				// source; a warning fails a file run only (lint's exit codes).
				for name, res := range map[string]cliResult{"inline": inline, "file": file, "stdin": stdin} {
					if !strings.Contains(res.stdout, "L001") {
						t.Errorf("lint of %s %q = %q, want L001", name, sql, res.stdout)
					}
				}
				continue
			}
			for name, res := range map[string]cliResult{"inline": inline, "file": file, "stdin": stdin} {
				if res.err != nil {
					t.Errorf("%s of %s %q: %v\n%s%s", c, name, sql, res.err, res.stdout, res.stderr)
				}
			}
			if c == "format" || c == "highlight" {
				for name, res := range map[string]cliResult{"inline": inline, "file": file, "stdin": stdin} {
					if c == "highlight" && sql != "" {
						continue // highlight echoes the whitespace it was given
					}
					if res.stdout != "" {
						t.Errorf("%s of %s %q printed %q, want nothing", c, name, sql, res.stdout)
					}
				}
			}
		}
		if res := runCLI(t, nil, "validate", sql); strings.TrimSpace(res.stdout) != "✅ Valid SQL" {
			t.Errorf("validate %q = %q, want ✅ Valid SQL", sql, res.stdout)
		}
		// optimize needs a statement, from every source.
		if res := runCLI(t, nil, "optimize", sql); res.err == nil || !strings.Contains(res.err.Error(), "no SQL statements found") {
			t.Errorf("optimize %q: err=%v, want no SQL statements found", sql, res.err)
		}
	}
	// transpile of empty input prints nothing and succeeds, inline or stdin
	// (TestTranspileSameForEveryInputMode covers files too).
	for _, src := range []struct {
		stdin *string
		args  []string
	}{{new(""), []string{"transpile"}}, {new("  "), []string{"transpile"}}, {nil, []string{"transpile", ""}}, {nil, []string{"transpile", "  "}}} {
		if res := runCLI(t, src.stdin, src.args...); res.err != nil || res.stdout != "" {
			t.Errorf("%v of blank input = %q, %v; want no output and success", src.args, res.stdout, res.err)
		}
	}
}

// Oracle WITH FUNCTION / WITH PROCEDURE declarations are not parsed, so
// validate reports them as unchecked procedural code and --strict fails
// (#1051), as for every other verbatim PL/SQL body.
func TestCLI_ValidateReportsWithFunctionAsUnchecked(t *testing.T) {
	inDir(t, t.TempDir())
	const sql = "WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x*2; END; SELECT f(1) FROM dual"
	path := writeTemp(t, "wf.sql", sql)
	for _, args := range [][]string{
		{"validate", "--dialect", "oracle", sql},
		{"validate", "--dialect", "oracle", path},
	} {
		res := runCLI(t, nil, args...)
		if res.err != nil || !strings.Contains(res.stdout, "1 statement(s) contain procedural code that was not fully checked: line 1") {
			t.Errorf("%v = %q, %v; want the unchecked note", args, res.stdout, res.err)
		}
		strict := append([]string{"validate", "--strict"}, args[1:]...)
		if res := runCLI(t, nil, strict...); res.err == nil {
			t.Errorf("%v succeeded; --strict must fail on unchecked declarations", strict)
		}
	}
	res := runCLI(t, nil, "validate", "--dialect", "oracle", "-f", "json", sql)
	var doc struct {
		Unchecked struct {
			Count      int `json:"count"`
			Statements []struct {
				Line   int    `json:"line"`
				Column int    `json:"column"`
				Kind   string `json:"kind"`
			} `json:"statements"`
		} `json:"unchecked_statements"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &doc); err != nil {
		t.Fatalf("json output %q: %v", res.stdout, err)
	}
	if doc.Unchecked.Count != 1 || len(doc.Unchecked.Statements) != 1 ||
		doc.Unchecked.Statements[0].Kind != "WITH FUNCTION" || doc.Unchecked.Statements[0].Column != 1 {
		t.Errorf("unchecked_statements = %+v, want one WITH FUNCTION at column 1", doc.Unchecked)
	}
}

// gosqlx lint runs the documented CLI rule set L001-L010 (docs/LINTING_RULES.md,
// "Which rules run where"), not the library's L001-L030 (#1051 keeps it).
func TestCLI_LintRunsTheDocumentedCoreRules(t *testing.T) {
	inDir(t, t.TempDir())
	res := runCLI(t, nil, "lint", "DELETE FROM t")
	if strings.Contains(res.stdout, "L011") {
		t.Errorf("lint reported a safety rule the CLI does not run: %q", res.stdout)
	}
	for _, rule := range createLinter().Rules() {
		if id := rule.ID(); id < "L001" || id > "L010" {
			t.Errorf("CLI linter runs %s, outside the documented L001-L010", id)
		}
	}
}
