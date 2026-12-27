// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"strings"
	"testing"
)

func TestLintProfileModes(t *testing.T) {
	inDir(t, t.TempDir())
	for _, tc := range []struct {
		query, rule string
		fails       bool
	}{
		{"DELETE FROM users", "L011", true},
		{"SELECT * FROM users", "L016", false},
		{"SELECT id FROM users LIMIT 2", "L028", false},
	} {
		path := writeTemp(t, "q.sql", tc.query)
		for _, mode := range []struct {
			name  string
			stdin *string
			input string
		}{
			{"file", nil, path},
			{"inline", nil, tc.query},
			{"stdin", new(tc.query), "-"},
		} {
			t.Run(tc.rule+"/"+mode.name, func(t *testing.T) {
				base := runCLI(t, mode.stdin, "lint", mode.input)
				core := runCLI(t, mode.stdin, "lint", "--profile", "core", mode.input)
				if base.err != nil || core.err != nil || core.stdout != base.stdout || strings.Contains(base.stdout, tc.rule) {
					t.Errorf("default = %q, %v; core = %q, %v", base.stdout, base.err, core.stdout, core.err)
				}
				full := runCLI(t, mode.stdin, "lint", "--profile", "full", mode.input)
				if (full.err != nil) != tc.fails || !strings.Contains(full.stdout, tc.rule) {
					t.Errorf("full = %q, %v; want %s, failed=%t", full.stdout, full.err, tc.rule, tc.fails)
				}
			})
		}
	}
}

func TestLintProfilePolicy(t *testing.T) {
	inDir(t, t.TempDir())
	long := "SELECT '" + strings.Repeat("a", 101) + "'"
	for _, tc := range []struct {
		name string
		args []string
		want string
		fail bool
	}{
		{"warning", []string{"--fail-on-warn", "SELECT * FROM users"}, "L016", true},
		{"info", []string{"--fail-on-warn", long}, "L005", false},
		{"length override", []string{"--max-length", "120", long}, "No violations found", false},
		{"dialect", []string{"--dialect", "sqlserver", "SELECT TOP 10 * FROM [users]"}, "L016", false},
		{"syntax", []string{"SELECT FROM WHERE ("}, "Syntax error", true},
		{"security", []string{"--security", "SELECT 1 FROM t WHERE a = 1 OR 1=1"}, "TAUTOLOGY", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := runCLI(t, nil, append([]string{"lint", "--profile=full"}, tc.args...)...)
			if (res.err != nil) != tc.fail || !strings.Contains(res.stdout, tc.want) {
				t.Errorf("got %q, %v; want %q, failed=%t", res.stdout, res.err, tc.want, tc.fail)
			}
		})
	}
}

func TestLintProfileRejectsInvalidBeforeInput(t *testing.T) {
	inDir(t, t.TempDir())
	const sql = "SELECT id FROM users  \n"
	for _, name := range []string{"", "unknown", "FULL"} {
		path := writeTemp(t, "q.sql", sql)
		for _, input := range []string{path, "missing.sql"} {
			res := runCLI(t, nil, "lint", "--profile="+name, "--auto-fix", input)
			if res.err == nil || !strings.Contains(res.err.Error(), "invalid --profile") || res.stdout != "" {
				t.Errorf("profile %q, input %q: %q, %v", name, input, res.stdout, res.err)
			}
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != sql {
			t.Fatalf("file changed: %q, %v", got, err)
		}
	}
}

func TestLintProfileAutoFixChecksRemainingErrors(t *testing.T) {
	inDir(t, t.TempDir())
	const sql = "DELETE FROM users  \n"
	path := writeTemp(t, "q.sql", sql)
	res := runCLI(t, nil, "lint", "--profile", "full", "--auto-fix", path)
	if res.err == nil || !strings.Contains(res.stdout, "L011") || !strings.Contains(res.stdout, "1 violation(s) remain") {
		t.Fatalf("after auto-fix: %q, %v", res.stdout, res.err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "DELETE FROM users\n" {
		t.Fatalf("fixed file: %q, %v", got, err)
	}
	stdin := runCLI(t, new(sql), "lint", "--profile", "full", "--auto-fix", "-")
	if stdin.err == nil || !strings.Contains(stdin.stdout, "[L011]") ||
		!strings.Contains(stdin.stdout, "Auto-fixed output:\nDELETE FROM users\n") ||
		!strings.Contains(stdin.stdout, "1 violation(s) remain") {
		t.Fatalf("after stdin auto-fix: %q, %v", stdin.stdout, stdin.err)
	}
}

func TestLintProfileHelp(t *testing.T) {
	res := runCLI(t, nil, "lint", "--help")
	for _, text := range []string{"--profile", "core", "full", "L001-L010", "L001-L030"} {
		if res.err != nil || !strings.Contains(res.stdout, text) {
			t.Fatalf("help missing %q: %q, %v", text, res.stdout, res.err)
		}
	}
}

func TestLintProfileAutoFixPreservesLiteral(t *testing.T) {
	inDir(t, t.TempDir())
	const sql = "SELECT * FROM users WHERE id = 'x\n\ty';\n"
	for _, strict := range []bool{false, true} {
		args := []string{"lint", "--profile", "full", "--auto-fix"}
		if strict {
			args = append(args, "--fail-on-warn")
		}
		path := writeTemp(t, "q.sql", sql)
		file := runCLI(t, nil, append(args, path)...)
		if (file.err != nil) != strict || !strings.Contains(file.stdout, "[L016]") {
			t.Errorf("file strict=%t: %q, %v", strict, file.stdout, file.err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != sql {
			t.Errorf("L016 changed file: %q, %v", got, err)
		}

		stdin := runCLI(t, new(sql), append(args, "-")...)
		if (stdin.err != nil) != strict || !strings.Contains(stdin.stdout, "[L016]") {
			t.Errorf("stdin strict=%t: %q, %v", strict, stdin.stdout, stdin.err)
		}
		if !strings.Contains(stdin.stdout, "Auto-fixed output:\n"+sql) {
			t.Errorf("L016 changed stdin: %q", stdin.stdout)
		}
	}
}
