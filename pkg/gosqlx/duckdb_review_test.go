// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The compact renderers normally differ from the formatter only in clause
// separators. Transpile can also canonicalize source spellings.
func checkReviewSQL(t *testing.T, d keywords.SQLDialect, input, formatted, compact, transpiled string) {
	t.Helper()
	if compact == "" {
		compact = strings.ReplaceAll(formatted, "\n", " ")
	}
	if transpiled == "" {
		transpiled = compact
	}
	for _, q := range []string{input, formatted, compact} {
		tree, err := ParseWithDialect(q, d)
		if err != nil {
			t.Fatalf("parse %s: %v", q, err)
		}
		got := tree.SQL()
		ast.ReleaseAST(tree)
		if got != compact {
			t.Errorf("SQL(%s) = %q, want %q", q, got, compact)
		}
		if got, err := FormatWithDialect(q, DefaultFormatOptions(), d); err != nil || got != formatted {
			t.Errorf("format %s = %q (%v), want %q", q, got, err, formatted)
		}
	}
	if got, err := Transpile(input, d, d); err != nil || got != transpiled {
		t.Errorf("transpile %s = %q (%v), want %q", input, got, err, transpiled)
	}
}

func TestDuckDBReviewOutput(t *testing.T) {
	for _, tc := range []struct{ input, formatted, transpiled string }{
		{`FROM '.review/a\b.csv'`, `FROM '.review/a\b.csv'`, `SELECT * FROM '.review/a\b.csv'`},
		{`FROM 'a''b\c.csv'`, `FROM 'a''b\c.csv'`, `SELECT * FROM 'a''b\c.csv'`},
		{"PIVOT (SELECT 'a' AS k, 1 AS v) ON k USING sum(v) LIMIT 50%", "PIVOT (SELECT 'a' AS k, 1 AS v)\nON k\nUSING sum(v)\nLIMIT 50%", ""},
		{"UNPIVOT (SELECT 1 AS x) ON x LIMIT 25%", "UNPIVOT (SELECT 1 AS x)\nON x\nLIMIT 25%", ""},
		{"SELECT 1 AS x UNION ALL BY NAME (SELECT 2 AS x) LIMIT 25%", "SELECT 1 AS x\nUNION ALL BY NAME\n(SELECT 2 AS x)\nLIMIT 25%", ""},
		{"PIVOT t ON k USING sum(v) LIMIT 10 PERCENT OFFSET 1", "PIVOT t\nON k\nUSING sum(v)\nLIMIT 10 PERCENT\nOFFSET 1", ""},
		{`SELECT * EXCLUDE ("a.b") FROM t`, `SELECT * EXCLUDE ("a.b")` + "\nFROM t", ""},
		{`SELECT COLUMNS(* EXCLUDE ("a.b")) FROM t`, `SELECT COLUMNS(* EXCLUDE ("a.b"))` + "\nFROM t", ""},
		{`SELECT * EXCLUDE (t.a, t."a.b", "a.b".c) FROM t`, `SELECT * EXCLUDE (t.a, t."a.b", "a.b".c)` + "\nFROM t", ""},
		{"SELECT * RENAME (t.a AS z) FROM (SELECT 1 AS a) t", "SELECT * RENAME (t.a AS z)\nFROM (SELECT 1 AS a) t", ""},
		{`SELECT * RENAME ("t.a" AS z) FROM t`, `SELECT * RENAME ("t.a" AS z)` + "\nFROM t", ""},
		{"SELECT [1,2,3][1: :2]", "SELECT [1, 2, 3][1: :2]", ""},
		{"SELECT a[1:-:2], b[:], c[1:], d[:2]", "SELECT a[1:-:2], b[:], c[1:], d[:2]", ""},
		{"SELECT CAST([] AS STRUCT(y VARCHAR[])[]) AS m", "SELECT CAST([] AS STRUCT(y VARCHAR [ ])[]) AS m", ""},
		{"SELECT CAST([] AS STRUCT(y VARCHAR[3], z INT[ ][])[]) AS m", "SELECT CAST([] AS STRUCT(y VARCHAR [ 3 ], z INT [ ] [ ])[]) AS m", ""},
	} {
		t.Run(tc.input, func(t *testing.T) {
			checkReviewSQL(t, keywords.DialectDuckDB, tc.input, tc.formatted, "", tc.transpiled)
		})
	}
}

func TestDuckDBReviewSharedRenderers(t *testing.T) {
	checkReviewSQL(t, keywords.DialectSnowflake, `SELECT * EXCLUDE ("a.b", t."a.b") FROM t`, `SELECT * EXCLUDE ("a.b", t."a.b")`+"\nFROM t", "", "")
	const set = "SELECT a\nFROM t\nUNION ALL\n(SELECT b\nFROM u\nORDER BY b\nLIMIT 1)"
	for d, tail := range map[keywords.SQLDialect]string{keywords.DialectClickHouse: "\nLIMIT 2 BY a\nLIMIT 5", keywords.DialectMariaDB: "\nLIMIT 2\nROWS EXAMINED 10"} {
		checkReviewSQL(t, d, strings.ReplaceAll(set+tail, "\n", " "), set+tail, "", "")
	}
}
