// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// These tests check that each option changes what the command prints.

const longSQL = "SELECT id, name, email FROM users WHERE active = 1 AND age > 21"

const longSQLWrapped = `SELECT id, name,
  email
FROM users
WHERE active = 1
  AND age > 21`

func mustRunCLI(t *testing.T, args ...string) string {
	t.Helper()
	res := runCLI(t, nil, args...)
	if res.err != nil {
		t.Fatalf("gosqlx %s: %v\n%s", strings.Join(args, " "), res.err, res.stderr)
	}
	return res.stdout
}

// useConfig runs the rest of the test in a directory with this .gosqlx.yml.
func useConfig(t *testing.T, content string) {
	t.Helper()
	t.Chdir(filepath.Dir(writeTemp(t, ".gosqlx.yml", content)))
}

func TestCLI_FormatMaxLine(t *testing.T) {
	sql := writeTemp(t, "q.sql", longSQL+"\n")

	plain := mustRunCLI(t, "format", sql)
	if !strings.Contains(plain, "SELECT id, name, email\n") || !strings.Contains(plain, "active = 1 AND age > 21") {
		t.Fatalf("without a limit the clauses stay on one line, got:\n%s", plain)
	}
	if got := mustRunCLI(t, "format", "--max-line", "20", sql); !strings.Contains(got, longSQLWrapped) {
		t.Errorf("got\n%s\nwant\n%s", got, longSQLWrapped)
	}
	if got, want := mustRunCLI(t, "format", "--compact", "--max-line", "20", sql), mustRunCLI(t, "format", "--compact", sql); got != want {
		t.Errorf("--max-line changed compact output:\n%s", got)
	}
	for _, bad := range []string{"-1", "501"} {
		if res := runCLI(t, nil, "format", "--max-line", bad, sql); res.err == nil {
			t.Errorf("--max-line %s was accepted", bad)
		}
	}
}

func TestCLI_FormatMaxLineConfig(t *testing.T) {
	sql := writeTemp(t, "q.sql", longSQL+"\n")
	useConfig(t, "format:\n  uppercase_keywords: true\n  max_line_length: 20\n")
	if got := mustRunCLI(t, "format", sql); !strings.Contains(got, longSQLWrapped) {
		t.Errorf("got\n%s\nwant\n%s", got, longSQLWrapped)
	}
	for _, length := range []string{"0", "80"} {
		if got := mustRunCLI(t, "format", "--max-line", length, sql); strings.Contains(got, longSQLWrapped) {
			t.Errorf("--max-line %s did not replace the configured limit:\n%s", length, got)
		}
	}
}

// What --max-line writes passes --check with the same limit.
func TestCLI_FormatMaxLineCheck(t *testing.T) {
	sql := writeTemp(t, "q.sql", longSQL+"\n")
	mustRunCLI(t, "format", "-i", "--max-line", "20", sql)
	mustRunCLI(t, "format", "--check", "--max-line", "20", sql)
	if res := runCLI(t, nil, "format", "--check", sql); res.err == nil {
		t.Error("--check without the limit accepted wrapped lines")
	}
}

func TestCLI_ParseAST(t *testing.T) {
	sql := writeTemp(t, "q.sql", "SELECT id FROM users WHERE id = 7")
	limit := func(t *testing.T, tree map[string]any) {
		t.Helper()
		statements, ok := tree["Statements"].([]any)
		if !ok || len(statements) != 1 {
			t.Fatalf("statements = %v", tree["Statements"])
		}
		statement, ok := statements[0].(map[string]any)
		if !ok || statement["Where"] == nil {
			t.Errorf("the tree has no WHERE clause: %v", statements[0])
		}
	}

	t.Run("text", func(t *testing.T) {
		without, with := mustRunCLI(t, "parse", sql), mustRunCLI(t, "parse", "--ast", sql)
		head, tree, found := strings.Cut(with, "\nTree:\n")
		if !found || head != strings.TrimSuffix(without, "\n")+"\n" && head != without {
			t.Fatalf("--ast must add a tree to the summary:\n%s", with)
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(tree), &doc); err != nil {
			t.Fatal(err)
		}
		limit(t, doc)
	})
	t.Run("yaml", func(t *testing.T) {
		var doc struct {
			Tree map[string]any `yaml:"tree"`
		}
		if err := yaml.Unmarshal([]byte(mustRunCLI(t, "parse", "--ast", "-f", "yaml", sql)), &doc); err != nil {
			t.Fatal(err)
		}
		limit(t, doc.Tree)
		if strings.Contains(mustRunCLI(t, "parse", "-f", "yaml", sql), "tree:") {
			t.Error("the tree is printed without --ast")
		}
	})
	t.Run("json", func(t *testing.T) {
		type report struct {
			Results struct {
				AST struct {
					Tree map[string]any `json:"tree"`
				} `json:"ast"`
			} `json:"results"`
		}
		var with, without report
		if err := json.Unmarshal([]byte(mustRunCLI(t, "parse", "--ast", "-f", "json", sql)), &with); err != nil {
			t.Fatal(err)
		}
		limit(t, with.Results.AST.Tree)
		if err := json.Unmarshal([]byte(mustRunCLI(t, "parse", "-f", "json", sql)), &without); err != nil {
			t.Fatal(err)
		}
		if without.Results.AST.Tree != nil {
			t.Error("the tree is printed without --ast")
		}
	})
	for _, pair := range [][]string{{"--ast", "--tree"}, {"--ast", "--tokens"}, {"--tokens", "--tree"}} {
		if res := runCLI(t, nil, "parse", pair[0], pair[1], sql); res.err == nil {
			t.Errorf("%v were accepted together", pair)
		}
	}
}

func TestCLI_AnalyzeFocus(t *testing.T) {
	const (
		security    = "🔒 Security Analysis"
		performance = "⚡ Performance Analysis"
		complexity  = "📈 Complexity Metrics"
	)
	parts := []struct{ title, category, key string }{
		{security, "security", "security_score"},
		{performance, "performance", "performance_score"},
		{complexity, "complexity", "complexity_metrics"},
	}
	// A tautology for the security part, SELECT * for the performance part.
	sql := writeTemp(t, "q.sql", "SELECT * FROM users WHERE id = 1 OR 1=1")
	const config = "analyze:\n  security: false\n  performance: true\n  complexity: false\n  all: false\n"

	for _, tc := range []struct {
		config string
		args   []string
		shown  string
	}{
		{"", nil, security + performance + complexity},
		{"", []string{"--security"}, security},
		{"", []string{"--performance"}, performance},
		{"", []string{"--complexity"}, complexity},
		{"", []string{"--security", "--complexity"}, security + complexity},
		{"", []string{"--security=false"}, performance + complexity},
		{"", []string{"--all"}, security + performance + complexity},
		{"", []string{"--security", "--all"}, security + performance + complexity},
		{config, nil, performance},
		{config, []string{"--security"}, security},
		{config, []string{"--all"}, security + performance + complexity},
	} {
		t.Run(fmt.Sprintf("config=%t %v", tc.config != "", tc.args), func(t *testing.T) {
			if tc.config != "" {
				useConfig(t, tc.config)
			}
			table := mustRunCLI(t, append(append([]string{"analyze"}, tc.args...), sql)...)
			var report map[string]any
			out := mustRunCLI(t, append(append([]string{"analyze", "-f", "json"}, tc.args...), sql)...)
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatal(err)
			}
			categories := map[string]bool{}
			issues, _ := report["issues"].([]any)
			for _, issue := range issues {
				if m, ok := issue.(map[string]any); ok {
					if c, ok := m["category"].(string); ok {
						categories[strings.ToLower(c)] = true
					}
				}
			}
			for _, part := range parts {
				want := strings.Contains(tc.shown, part.title)
				if strings.Contains(table, part.title) != want {
					t.Errorf("table shows %q = %v, want %v:\n%s", part.title, !want, want, table)
				}
				if _, ok := report[part.key]; ok != want {
					t.Errorf("JSON has %s = %v, want %v", part.key, ok, want)
				}
				if part.title != complexity && categories[part.category] != want {
					t.Errorf("JSON has %s issues = %v, want %v:\n%s", part.category, !want, want, out)
				}
			}
			if star := strings.Contains(table, "Replace SELECT *"); star != strings.Contains(tc.shown, performance) {
				t.Errorf("SELECT * recommendation shown = %v:\n%s", star, table)
			}
		})
	}
}

// The overall score counts only the parts that are shown.
func TestCLI_AnalyzeFocusScore(t *testing.T) {
	var report struct {
		Overall  int  `json:"overall_score"`
		Security *int `json:"security_score"`
	}
	out := mustRunCLI(t, "analyze", "--security", "-f", "json", writeTemp(t, "q.sql", "SELECT * FROM users WHERE id = 1 OR 1=1"))
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report.Security == nil || *report.Security == 100 || report.Overall != *report.Security {
		t.Errorf("overall score differs from the only score shown:\n%s", out)
	}
	clean := mustRunCLI(t, "analyze", "--security", writeTemp(t, "q.sql", "SELECT id FROM users"))
	if !strings.Contains(clean, "Nothing to improve in the selected parts") {
		t.Errorf("a report on one part must not praise the whole query:\n%s", clean)
	}
}

func TestCLI_ConfigInitForce(t *testing.T) {
	path := writeTemp(t, "gosqlx.yml", "mine: true\n")
	if res := runCLI(t, nil, "config", "init", "--path", path); res.err == nil {
		t.Error("config init replaced a file without --force")
	}
	mustRunCLI(t, "config", "init", "--force", "--path", path)
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), "mine") || !strings.Contains(string(data), "max_line_length: 0") {
		t.Errorf("config init --force wrote %q, %v", data, err)
	}
	mustRunCLI(t, "config", "validate", "--file", path)
}

// -o is a global flag; config show and stats write to it too.
func TestCLI_OutputFile(t *testing.T) {
	cfg := writeTemp(t, "gosqlx.yml", "format:\n  indent: 3\n")
	for want, args := range map[string][]string{
		"indent: 3": {"config", "show", "--file", cfg},
		"POOL":      {"stats"},
		"\"gets\"":  {"stats", "--json"},
	} {
		t.Chdir(t.TempDir())
		if stdout := mustRunCLI(t, append(args, "-o", "out")...); strings.Contains(stdout, want) {
			t.Errorf("%v: printed to standard output as well", args)
		}
		data, err := os.ReadFile("out")
		if err != nil || !strings.Contains(strings.ToLower(string(data)), strings.ToLower(want)) {
			t.Errorf("%v: file holds %q, %v", args, data, err)
		}
	}
}

// An issue without a title is headed by its description, not by nothing.
func TestCLI_AnalyzeIssueHead(t *testing.T) {
	out := mustRunCLI(t, "analyze", "DELETE FROM users")
	if !strings.Contains(out, "[CRITICAL] DELETE without WHERE") {
		t.Errorf("no description after the severity:\n%s", out)
	}
}
