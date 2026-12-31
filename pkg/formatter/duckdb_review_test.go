// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestDuckDBReviewLower(t *testing.T) {
	opts := ast.CompactStyle()
	opts.Dialect = "duckdb"
	opts.KeywordCase = ast.KeywordLower
	for _, tc := range []struct{ sql, want string }{
		{`SELECT * EXCLUDE ("a.b", t.a, t."a.b") FROM t`, `select * exclude ("a.b", t.a, t."a.b") from t`},
		{`SELECT COLUMNS(* EXCLUDE ("a.b")) FROM t`, `select COLUMNS(* exclude ("a.b")) from t`},
		{`SELECT * REPLACE (9 AS t.a, 11 AS "a.b") RENAME (t.b AS z, "t.b" AS w) FROM t`, `select * replace (9 as t.a, 11 as "a.b") rename (t.b as z, "t.b" as w) from t`},
		{`FROM '.review/a\b.csv'`, `select * from '.review/a\b.csv'`},
		{"SELECT CAST([] AS STRUCT(y VARCHAR[])[]) AS m", "select cast([] as STRUCT(y varchar [ ])[]) as m"},
		{"SELECT [1,2,3][1: :2]", "select [1, 2, 3][1: :2]"},
		{"(PIVOT t ON k USING sum(v)) LIMIT 50%", "(pivot t on k using sum(v)) limit 50%"},
		{"SELECT j -> p AS v FROM t", "select j -> p as v from t"},
		{"SELECT list_transform(l, x -> x + 1) FROM t", "select list_transform(l, x -> x + 1) from t"},
		{"SELECT list_transform([1,2], lambda x,: x + 1)", "select list_transform([1, 2], lambda x: x + 1)"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, keywords.DialectDuckDB)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if got, err := formatter.FormatASTChecked(tree, opts); err != nil || got != tc.want {
				t.Errorf("got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}
