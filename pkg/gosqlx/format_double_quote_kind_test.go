// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// quotedTokenKinds lists, in walk order, how the parser read every name and
// literal of sql in dialect: a quoted name with its delimiter, a bare name,
// or a string. Formatting must leave this list unchanged.
func quotedTokenKinds(t *testing.T, sql, dialect string) []string {
	t.Helper()
	tree, err := gosqlx.ParseWithDialect(sql, keywords.SQLDialect(dialect))
	if err != nil {
		t.Fatalf("parse %q in %s: %v", sql, dialect, err)
	}
	defer ast.ReleaseAST(tree)
	var kinds []string
	ast.Inspect(tree, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.Identifier:
			if v.Quoted || v.QuoteStyle != 0 {
				kinds = append(kinds, fmt.Sprintf("name %q quoted", v.Name))
			} else {
				kinds = append(kinds, fmt.Sprintf("name %q", v.Name))
			}
		case *ast.LiteralValue:
			kinds = append(kinds, fmt.Sprintf("%s %v", v.Type, v.Value))
		}
		return true
	})
	return kinds
}

// TestFormat_DoubleQuotedTokensKeepTheirKind checks that formatting writes a
// double-quoted token back the way the parser read it in that dialect: in
// MySQL, MariaDB and SQLite the parser reads "x" as a quoted name and the
// formatter must keep the double quotes (dropping them, or writing 'x', would
// turn it into a bare name or a string on the engine); in BigQuery the
// parser reads "x" as a string and the formatter must keep it a string.
func TestFormat_DoubleQuotedTokensKeepTheirKind(t *testing.T) {
	cases := []struct {
		dialect, sql string
		// want lists substrings the formatted SQL must contain.
		want []string
	}{
		{"mysql", `SELECT "abc", "a""b" AS x FROM t WHERE c = "v"`, []string{`"abc"`, `"a""b"`, `= "v"`}},
		{"mysql", `INSERT INTO t VALUES ("x")`, []string{`("x")`}},
		{"mysql", `SELECT * FROM "t" WHERE "col" = 1 ORDER BY "col"`, []string{`FROM "t"`, `WHERE "col"`, `BY "col"`}},
		{"mysql", `SELECT x AS "al", CONCAT("a", y) FROM t`, []string{`AS "al"`, `CONCAT("a", y)`}},
		{"mariadb", `SELECT "abc" FROM t WHERE c IN ("v", "w")`, []string{`"abc"`, `IN ("v", "w")`}},
		{"sqlite", `SELECT "abc" FROM "t" WHERE c = "v"`, []string{`"abc"`, `FROM "t"`, `= "v"`}},
		{"sqlite", `CREATE TABLE "t" ("a" INTEGER)`, []string{`"t"`, `"a"`}},
		{"bigquery", `SELECT "abc", "a""b" AS x FROM t WHERE c = "v"`, []string{`'abc'`, `= 'v'`}},
		{"bigquery", `SELECT * FROM t WHERE "col" = 1`, []string{`'col' = 1`}},
		{"bigquery", `SELECT "it's", 'say "hi"'`, nil},
	}
	opts := []gosqlx.FormatOptions{
		{IndentSize: 2},
		{IndentSize: 2, UppercaseKeywords: true, AddSemicolon: true},
	}
	for _, tc := range cases {
		for _, o := range opts {
			t.Run(tc.dialect+"/"+tc.sql, func(t *testing.T) {
				out, err := gosqlx.FormatWithDialect(tc.sql, o, keywords.SQLDialect(tc.dialect))
				if err != nil {
					t.Fatalf("format: %v", err)
				}
				in, got := quotedTokenKinds(t, tc.sql, tc.dialect), quotedTokenKinds(t, out, tc.dialect)
				if strings.Join(in, "\n") != strings.Join(got, "\n") {
					t.Fatalf("formatting changed how tokens are read\ninput:  %s\noutput: %s\nwant kinds: %q\ngot kinds:  %q", tc.sql, out, in, got)
				}
				for _, w := range tc.want {
					if !strings.Contains(out, w) {
						t.Errorf("output %q does not contain %q", out, w)
					}
				}
			})
		}
	}
}
