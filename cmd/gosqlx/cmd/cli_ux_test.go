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
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// inDir runs the test with dir as the working directory, where a
// .gosqlx.yml is discovered.
func inDir(t *testing.T, dir string) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	t.Setenv("HOME", t.TempDir())
}

func writeIn(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCLI_FormatIndentOutOfRangeIsAnError(t *testing.T) {
	for _, indent := range []string{"-1", "9", "1000"} {
		t.Run(indent, func(t *testing.T) {
			res := runCLI(t, nil, "format", "--indent="+indent, "select 1")
			if res.err == nil || !strings.Contains(res.err.Error(), "indent must be between 0 and 8") {
				t.Fatalf("err = %v, want an indent range error", res.err)
			}
		})
	}
	if res := runCLI(t, nil, "format", "--indent=0", "select 1"); res.err != nil {
		t.Fatalf("--indent=0: %v", res.err)
	}
}

func TestCLI_InvalidConfigFileIsAnError(t *testing.T) {
	cases := map[string]string{
		"indent":  "format:\n  indent: 99\n",
		"dialect": "validate:\n  dialect: klingon\n",
		"syntax":  "format: [\n",
	}
	for name, yml := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeIn(t, dir, ".gosqlx.yml", yml)
			inDir(t, dir)
			for _, args := range [][]string{
				{"format", "select 1"}, {"validate", "select 1"}, {"parse", "select 1"},
				{"analyze", "select 1"},
			} {
				res := runCLI(t, nil, args...)
				if res.err == nil || !strings.Contains(res.err.Error(), ".gosqlx.yml") {
					t.Errorf("%v: err = %v, want an error naming .gosqlx.yml", args, res.err)
				}
			}
		})
	}
}

func TestCLI_ConfigValidateReportsFailures(t *testing.T) {
	dir := t.TempDir()
	broken := writeIn(t, dir, "broken.yml", "format: [\n")
	invalid := writeIn(t, dir, "invalid.yml", "format:\n  indent: 99\n")
	for name, file := range map[string]string{
		"missing": filepath.Join(dir, "nope.yml"), "broken": broken, "invalid": invalid,
	} {
		t.Run(name, func(t *testing.T) {
			res := runCLI(t, nil, "config", "validate", "--file", file)
			if res.err == nil {
				t.Fatal("want a failing exit status")
			}
			if strings.TrimSpace(res.stdout+res.stderr+res.err.Error()) == "" {
				t.Fatal("failure printed nothing")
			}
		})
	}
}

func TestCLI_ConfigShowNamesTheLoadedFile(t *testing.T) {
	dir := t.TempDir()
	writeIn(t, dir, ".gosqlx.yml", "format:\n  indent: 4\n")
	inDir(t, dir)
	res := runCLI(t, nil, "config", "show")
	if res.err != nil {
		t.Fatal(res.err)
	}
	if !strings.Contains(res.stdout, "Source: .gosqlx.yml") {
		t.Errorf("config show did not name the loaded file:\n%s", res.stdout)
	}
	empty := t.TempDir()
	inDir(t, empty)
	res = runCLI(t, nil, "config", "show")
	if res.err != nil || !strings.Contains(res.stdout, "Source: default configuration") {
		t.Errorf("config show without a file: %v\n%s", res.err, res.stdout)
	}
}

func TestCLI_QuotedGlobsAndDirectories(t *testing.T) {
	dir := t.TempDir()
	a := writeIn(t, dir, "a.sql", "select 1")
	b := writeIn(t, dir, "b.sql", "select 2")
	txt := writeIn(t, dir, "notes.txt", "this is not sql")
	pat := filepath.Join(dir, "*.sql")

	res := runCLI(t, nil, "lint", pat)
	if strings.Contains(res.stdout+res.stderr+errString(res.err), "no such file") {
		t.Errorf("lint did not expand the glob: %v\n%s%s", res.err, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "Total files: 2") {
		t.Errorf("lint glob should see 2 files:\n%s", res.stdout)
	}

	res = runCLI(t, nil, "format", "-i", pat)
	if res.err != nil {
		t.Fatalf("format -i glob: %v\n%s%s", res.err, res.stdout, res.stderr)
	}
	for _, p := range []string{a, b} {
		got, _ := os.ReadFile(p)
		if !strings.HasPrefix(string(got), "SELECT") {
			t.Errorf("%s not formatted: %q", p, got)
		}
	}

	// A directory contributes only its *.sql files: notes.txt is left alone
	// and does not fail the run.
	res = runCLI(t, nil, "format", "-i", dir)
	if res.err != nil {
		t.Fatalf("format -i dir: %v\n%s%s", res.err, res.stdout, res.stderr)
	}
	if got, _ := os.ReadFile(txt); string(got) != "this is not sql" {
		t.Errorf("non-.sql file was touched: %q", got)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestCLI_FormatInPlaceWithOutputIsAUsageError(t *testing.T) {
	dir := t.TempDir()
	a := writeIn(t, dir, "a.sql", "select 1")
	res := runCLI(t, nil, "format", "-i", "-o", filepath.Join(dir, "out.sql"), a)
	if res.err == nil || !strings.Contains(res.err.Error(), "cannot be used together") {
		t.Fatalf("err = %v", res.err)
	}
	if got, _ := os.ReadFile(a); string(got) != "select 1" {
		t.Errorf("input was modified: %q", got)
	}
}

func TestCLI_UnknownOutputFormatIsRejected(t *testing.T) {
	for _, args := range [][]string{
		{"-f", "xml", "parse", "select 1"},
		{"-f", "xml", "analyze", "select 1"},
		{"-f", "xml", "optimize", "select 1"},
	} {
		res := runCLI(t, nil, args...)
		if res.err == nil || !strings.Contains(res.err.Error(), "does not support -f/--format") {
			t.Errorf("%v: err = %v", args, res.err)
		}
	}
	if res := runCLI(t, nil, "-f", "json", "parse", "select 1"); res.err != nil {
		t.Errorf("-f json: %v", res.err)
	}
}

func TestCLI_FormatWritesTrailingNewline(t *testing.T) {
	dir := t.TempDir()
	a := writeIn(t, dir, "a.sql", "select 1")
	if res := runCLI(t, nil, "format", "-i", a); res.err != nil {
		t.Fatal(res.err)
	}
	if got, _ := os.ReadFile(a); !bytes.HasSuffix(got, []byte("\n")) {
		t.Errorf("-i output has no trailing newline: %q", got)
	}
	b := writeIn(t, dir, "b.sql", "select 2")
	out := filepath.Join(dir, "out.sql")
	if res := runCLI(t, nil, "format", "-o", out, b); res.err != nil {
		t.Fatal(res.err)
	}
	if got, _ := os.ReadFile(out); !bytes.HasSuffix(got, []byte("\n")) {
		t.Errorf("-o output has no trailing newline: %q", got)
	}
}

func TestCLI_LintSecurityRunsOnStdinAndInline(t *testing.T) {
	const sql = "SELECT 1 FROM t WHERE a = 1 OR 1=1;\n"
	res := runCLI(t, new(sql), "lint", "--security")
	if res.err == nil || !strings.Contains(res.err.Error(), "security finding") {
		t.Errorf("stdin: err = %v, want a security failure", res.err)
	}
	if !strings.Contains(res.stdout, "TAUTOLOGY") {
		t.Errorf("stdin: no tautology reported:\n%s", res.stdout)
	}
	res = runCLI(t, nil, "lint", "--security", sql)
	if res.err == nil || !strings.Contains(res.err.Error(), "security finding") {
		t.Errorf("inline: err = %v", res.err)
	}
}

func TestCLI_HelpDoesNotClaimADefaultDialect(t *testing.T) {
	for _, c := range []string{"format", "analyze", "parse", "lint", "watch"} {
		res := runCLI(t, nil, c, "--help")
		if res.err != nil {
			t.Fatal(res.err)
		}
		if strings.Contains(res.stdout, "default: postgresql") {
			t.Errorf("%s --help claims a postgresql default:\n%s", c, res.stdout)
		}
	}
}

func TestCLI_ParseOutputIsDeterministic(t *testing.T) {
	const sql = "SELECT a, b FROM t JOIN u ON t.id = u.id WHERE a > 1 GROUP BY a, b ORDER BY a LIMIT 5"
	for _, args := range [][]string{{"parse", sql}, {"parse", "-f", "yaml", sql}, {"analyze", sql}} {
		first := runCLI(t, nil, args...)
		if first.err != nil {
			t.Fatal(first.err)
		}
		want := withoutGeneratedAt(first.stdout)
		for i := 0; i < 30; i++ {
			if got := withoutGeneratedAt(runCLI(t, nil, args...).stdout); got != want {
				t.Fatalf("%v: output differs between runs:\n%s\n---\n%s", args, want, got)
			}
		}
	}
}

// withoutGeneratedAt drops the analyze report's "Generated at:" line: it
// holds the wall-clock time, so two runs that straddle a second differ there
// by design. Everything else in the report must be identical between runs.
func withoutGeneratedAt(out string) string {
	lines := strings.Split(out, "\n")
	kept := lines[:0]
	for _, l := range lines {
		if !strings.HasPrefix(strings.TrimSpace(l), "Generated at:") {
			kept = append(kept, l)
		}
	}
	return strings.Join(kept, "\n")
}

func TestCLI_ParseReportsTheRealVersion(t *testing.T) {
	for _, args := range [][]string{{"parse", "select 1"}, {"-f", "json", "parse", "select 1"}} {
		res := runCLI(t, nil, args...)
		if res.err != nil {
			t.Fatal(res.err)
		}
		if strings.Contains(res.stdout, "2.0.0-alpha") {
			t.Errorf("%v reports the hard-coded parser version:\n%s", args, res.stdout)
		}
	}
}

func TestWatchColoursOnlyOnTerminals(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	var buf bytes.Buffer
	if colorEnabled(&buf) {
		t.Error("a non-terminal writer must not get colour")
	}
	if got := (painter{on: colorEnabled(&buf)}).red("x"); got != "x" {
		t.Errorf("painter on a buffer = %q", got)
	}
	if got := (painter{on: true}).red("x"); got != "\033[31mx\033[0m" {
		t.Errorf("painter on = %q", got)
	}
	t.Setenv("NO_COLOR", "1")
	if colorEnabled(os.Stdout) {
		t.Error("NO_COLOR must disable colour")
	}
}

func TestCLI_NoStatementInputIsValidEverywhere(t *testing.T) {
	for _, content := range []string{"", "  \n", "-- c\n", ";", " ; ;\n"} {
		path := writeTemp(t, "none.sql", content)
		for _, cmd := range []string{"validate", "parse", "format"} {
			res := runCLI(t, nil, cmd, path)
			if res.err != nil {
				t.Errorf("%s %q: %v\n%s%s", cmd, content, res.err, res.stdout, res.stderr)
			}
		}
		if strings.Contains(content, ";") {
			if res := runCLI(t, nil, "lint", path); res.err != nil && strings.Contains(res.err.Error(), "invalid SQL") {
				t.Errorf("lint %q: %v", content, res.err)
			}
		}
	}
	for _, cmd := range []string{"validate", "parse", "format"} {
		if res := runCLI(t, new(";\n"), cmd); res.err != nil {
			t.Errorf("%s of stdin ';': %v", cmd, res.err)
		}
	}
}

func TestCLI_LintLoadsConfig(t *testing.T) {
	dir := t.TempDir()
	writeIn(t, dir, ".gosqlx.yml", "format:\n  indent: 99\n")
	inDir(t, dir)
	for _, args := range [][]string{{"lint", "select 1"}, {"lint", "-"}} {
		var stdin *string
		if args[1] == "-" {
			stdin = new("select 1\n")
		}
		res := runCLI(t, stdin, args...)
		if res.err == nil || !strings.Contains(res.err.Error(), ".gosqlx.yml") {
			t.Errorf("%v: err = %v, want an error naming .gosqlx.yml", args, res.err)
		}
	}
}

func TestCLI_ConfiguredDialectAppliesToLintAndInlineValidate(t *testing.T) {
	const top = "SELECT TOP 5 * FROM t"
	dir := t.TempDir()
	inDir(t, dir)
	if res := runCLI(t, nil, "validate", top); res.err == nil {
		t.Fatal("validate of T-SQL TOP without a dialect should fail")
	}
	writeIn(t, dir, ".gosqlx.yml", "validate:\n  dialect: sqlserver\n")
	if res := runCLI(t, nil, "validate", top); res.err != nil {
		t.Errorf("validate inline with validate.dialect=sqlserver: %v", res.err)
	}
	if res := runCLI(t, nil, "lint", top); res.err != nil && strings.Contains(res.err.Error(), "invalid SQL") {
		t.Errorf("lint inline with validate.dialect=sqlserver: %v", res.err)
	}
	// An explicit --dialect wins over the configuration.
	if res := runCLI(t, nil, "validate", "--dialect", "postgresql", top); res.err == nil {
		t.Error("--dialect postgresql should override the configured dialect")
	}
}

func TestCLI_NoStatementsAnalyzeReportsEmptyOptimizeRefuses(t *testing.T) {
	dir := t.TempDir()
	for _, content := range []string{"", "  \n", "-- c\n", ";"} {
		path := writeIn(t, dir, "none.sql", content)
		// analyze: an empty report, as gosqlx.Analyze, MCP and WASM.
		if res := runCLI(t, nil, "analyze", path); res.err != nil || !strings.Contains(res.stdout, "0 statements") {
			t.Errorf("analyze of %q: %q, %v; want an empty report", content, res.stdout, res.err)
		}
		// optimize needs a statement to work on.
		res := runCLI(t, nil, "optimize", path)
		if got := errString(res.err); !strings.HasPrefix(got, "no SQL statements found") {
			t.Errorf("optimize of %q: error = %q, want it to start with \"no SQL statements found\"", content, got)
		}
	}
}

func TestCLI_FormatInPlaceAddsMissingFinalNewline(t *testing.T) {
	dir := t.TempDir()
	a := writeIn(t, dir, "a.sql", "SELECT 1")
	// --check tolerates a missing final newline ...
	if res := runCLI(t, nil, "format", "--check", a); res.err != nil {
		t.Errorf("--check: %v", res.err)
	}
	// ... but -i still writes one.
	if res := runCLI(t, nil, "format", "-i", a); res.err != nil {
		t.Fatal(res.err)
	}
	if got, _ := os.ReadFile(a); string(got) != "SELECT 1\n" {
		t.Errorf("-i result = %q, want \"SELECT 1\\n\"", got)
	}
}

func TestCLI_UnknownConfigKeyWarnsAndKeepsExitStatus(t *testing.T) {
	cases := map[string]struct {
		yml, key string
	}{
		// origin/main ignored these silently; existing CI must keep passing.
		"top-level dialect":  {"dialect: postgresql\n", "dialect (line 1)"},
		"misspelled section": {"validation:\n  dialect: klingon\n", "validation (line 1)"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeIn(t, dir, ".gosqlx.yml", tc.yml)
			inDir(t, dir)
			for _, args := range [][]string{
				{"validate", "select 1"}, {"format", "select 1"}, {"parse", "select 1"},
				{"analyze", "select 1"}, {"lint", "select 1"},
			} {
				res := runCLI(t, nil, args...)
				if res.err != nil {
					t.Errorf("%v: err = %v, want success", args, res.err)
				}
				if strings.Count(res.stderr, "warning:") != 1 ||
					!strings.Contains(res.stderr, ".gosqlx.yml") || !strings.Contains(res.stderr, tc.key) {
					t.Errorf("%v: stderr = %q, want one warning naming .gosqlx.yml and %s", args, res.stderr, tc.key)
				}
				if strings.Contains(res.stdout, "warning:") {
					t.Errorf("%v: the warning leaked to stdout: %q", args, res.stdout)
				}
			}
		})
	}
}

func TestCLI_UnknownConfigKeyWarnsOncePerRun(t *testing.T) {
	dir := t.TempDir()
	writeIn(t, dir, ".gosqlx.yml", "dialect: postgresql\n")
	a := writeIn(t, dir, "a.sql", "SELECT 1;\n")
	b := writeIn(t, dir, "b.sql", "SELECT 2;\n")
	inDir(t, dir)
	// One warning per run, and every run reports it again (nothing is kept
	// between runs). Inline SQL with a machine-readable format loads the
	// configuration twice in one run (validateInlineSQL, then
	// validateContent), so it is the case the per-run dedupe exists for.
	runs := [][]string{
		{"validate", a, b},
		{"validate", "-f", "json", "select 1"},
		{"validate", "--output-format", "sarif", "select 1"},
	}
	for _, args := range runs {
		for i := range 2 {
			res := runCLI(t, nil, args...)
			if res.err != nil {
				t.Fatalf("%v run %d: %v", args, i, res.err)
			}
			if n := strings.Count(res.stderr, "warning:"); n != 1 {
				t.Errorf("%v run %d: %d warnings, want 1: %q", args, i, n, res.stderr)
			}
		}
	}
	res := runCLI(t, nil, "config", "validate", "--file", ".gosqlx.yml")
	if res.err != nil || strings.Count(res.stderr, "warning:") != 1 {
		t.Errorf("config validate: err = %v, stderr = %q, want one warning", res.err, res.stderr)
	}
}

func TestCLI_ValidateOutputFormatIsCaseInsensitive(t *testing.T) {
	if res := runCLI(t, nil, "-f", "JSON", "validate", "select 1"); res.err != nil {
		t.Errorf("-f JSON: %v", res.err)
	}
}
