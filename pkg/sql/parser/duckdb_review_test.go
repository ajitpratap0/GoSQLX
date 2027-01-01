// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Check the tree as well as the spellings. In particular a source column
// alias list or query tail moved across parentheses changes the binding.
func TestDuckDBReviewGrammar(t *testing.T) {
	const d = keywords.DialectDuckDB
	for _, tc := range []struct{ input, formatted, transpiled string }{
		{"FROM range(2) SELECT range USING SAMPLE 100%", "FROM range(2)\nSELECT range\nUSING SAMPLE 100%", "SELECT range FROM range(2) USING SAMPLE 100 PERCENT"},
		{"FROM range(2) SELECT range USING SAMPLE 100 PERCENT", "FROM range(2)\nSELECT range\nUSING SAMPLE 100 PERCENT", "SELECT range FROM range(2) USING SAMPLE 100 PERCENT"},
		{"SELECT * FROM range(2) t(i) PIVOT (count(*) FOR i IN (0,1))", "SELECT *\nFROM range(2) t(i) PIVOT (count(*) FOR i IN (0, 1))", ""},
		{"SELECT * FROM range(2) t(i) UNPIVOT (x FOR n IN (i))", "SELECT *\nFROM range(2) t(i) UNPIVOT (x FOR n IN (i))", ""},
		{"SELECT * FROM range(2) t(i) PIVOT (count(*) FOR i IN (0,1)) AS r(a,b)", "SELECT *\nFROM range(2) t(i) PIVOT (count(*) FOR i IN (0, 1)) AS r(a, b)", ""},
		{"PIVOT (SELECT 'a' AS k, 1 AS v) ON upper(k) IN ('A' AS x) USING sum(v)", "PIVOT (SELECT 'a' AS k, 1 AS v)\nON upper(k) IN ('A' AS x)\nUSING sum(v)", ""},
		{"PIVOT t ON upper(trim(k)) IN ('A' AS x, 'B' AS y) USING sum(v)", "PIVOT t\nON upper(trim(k)) IN ('A' AS x, 'B' AS y)\nUSING sum(v)", ""},
		{"SELECT * REPLACE (9 AS t.a) FROM (SELECT 1 AS a) t", "SELECT * REPLACE (9 AS t.a)\nFROM (SELECT 1 AS a) t", ""},
		{`SELECT * REPLACE (9 AS "t.a", 10 AS t."a.b") FROM t`, `SELECT * REPLACE (9 AS "t.a", 10 AS t."a.b")` + "\nFROM t", ""},
		{"SELECT * FROM (a POSITIONAL JOIN b) AS m", "SELECT *\nFROM (a POSITIONAL JOIN b) AS m", "SELECT * FROM (a POSITIONAL JOIN b) m"},
		{"SELECT * FROM (a JOIN b ON a.id = b.id) AS m", "SELECT *\nFROM (a INNER JOIN b ON a.id = b.id) AS m", "SELECT * FROM (a INNER JOIN b ON a.id = b.id) m"},
		{"SELECT * FROM a LEFT JOIN (b JOIN c USING (id)) AS m USING (id)", "SELECT *\nFROM a\nLEFT JOIN (b INNER JOIN c USING (id)) AS m USING (id)", "SELECT * FROM a LEFT JOIN (b INNER JOIN c USING (id)) m USING (id)"},
		{"SELECT * FROM (a CROSS JOIN b) m(x, y)", "SELECT *\nFROM (a CROSS JOIN b) m(x, y)", ""},
		{"(PIVOT (SELECT 'a' AS k, 1 AS v) ON k USING sum(v)) ORDER BY ALL", "(PIVOT (SELECT 'a' AS k, 1 AS v)\nON k\nUSING sum(v))\nORDER BY ALL", ""},
		{"WITH q AS (FROM a) (PIVOT q ON category USING sum(amount))", "WITH q AS (FROM a)\n(PIVOT q\nON category\nUSING sum(amount))", "WITH q AS (SELECT * FROM a) (PIVOT q ON category USING sum(amount))"},
		{"(UNPIVOT t ON x) LIMIT 25%", "(UNPIVOT t\nON x)\nLIMIT 25%", ""},
		{"(PIVOT t ON k USING sum(v) LIMIT 25%)", "(PIVOT t\nON k\nUSING sum(v)\nLIMIT 25%)", ""},
		{"WITH q AS (FROM a) (PIVOT q ON category USING sum(amount)) UNION ALL BY NAME FROM q", "WITH q AS (FROM a)\n(PIVOT q\nON category\nUSING sum(amount))\nUNION ALL BY NAME\nFROM q", "WITH q AS (SELECT * FROM a) (PIVOT q ON category USING sum(amount)) UNION ALL BY NAME SELECT * FROM q"},
		{"SELECT a:* EXCLUDE (x) FROM (SELECT 1 AS x, 2 AS y)", "SELECT a: * EXCLUDE (x)\nFROM (SELECT 1 AS x, 2 AS y)", "SELECT * EXCLUDE (x) AS a FROM (SELECT 1 AS x, 2 AS y)"},
		{"SELECT a:* RENAME (x AS y) FROM t", "SELECT a: * RENAME (x AS y)\nFROM t", "SELECT * RENAME (x AS y) AS a FROM t"},
		{"FROM range(2), SELECT range", "FROM range(2)\nSELECT range", "SELECT range FROM range(2)"},
		{"FROM a, b, SELECT *", "FROM a, b\nSELECT *", "SELECT * FROM a, b"},
		{"SELECT list_transform([1,2], lambda x,: x + 1)", "SELECT list_transform([1, 2], lambda x: x + 1)", ""},
		{"SELECT list_transform(l, lambda x,i,: x+i)", "SELECT list_transform(l, lambda x, i: x + i)", ""},
		{"SELECT [x FOR x, IN [1,2]]", "SELECT [x FOR x IN [1, 2]]", ""},
		{"SELECT [x+i FOR x,i, IN l]", "SELECT [x + i FOR x, i IN l]", ""},
		{"SELECT x, count(*) FROM range(2) t(x) GROUP BY x,", "SELECT x, count(*)\nFROM range(2) t(x)\nGROUP BY x", ""},
		{"SELECT x FROM range(2) t(x) ORDER BY x,", "SELECT x\nFROM range(2) t(x)\nORDER BY x", ""},
		{"SELECT x FROM t GROUP BY x, HAVING count(*) > 1", "SELECT x\nFROM t\nGROUP BY x\nHAVING count(*) > 1", ""},
		{"SELECT x FROM t ORDER BY x, LIMIT 1", "SELECT x\nFROM t\nORDER BY x\nLIMIT 1", ""},
		{"SELECT * FROM (SELECT x FROM t GROUP BY x,) u", "SELECT *\nFROM (SELECT x FROM t GROUP BY x) u", ""},
		{"SELECT * FROM (SELECT x FROM t ORDER BY x,) u", "SELECT *\nFROM (SELECT x FROM t ORDER BY x) u", ""},
		{"SELECT x FROM t GROUP BY x,;", "SELECT x\nFROM t\nGROUP BY x", ""},
		{"SELECT sum(x ORDER BY x,) FROM t", "SELECT sum(x ORDER BY x)\nFROM t", ""},
		{"SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY x,) FROM t", "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY x)\nFROM t", ""},
		{"SELECT sum(x) OVER (PARTITION BY y, ORDER BY x,) FROM t", "SELECT sum(x) OVER (PARTITION BY y ORDER BY x)\nFROM t", ""},
		{"SELECT DISTINCT ON (x,) x FROM t", "SELECT DISTINCT ON (x) x\nFROM t", ""},
		{"SELECT x FROM t GROUP BY GROUPING SETS ((x,), (),)", "SELECT x\nFROM t\nGROUP BY GROUPING SETS((x), ())", ""},
		{"SELECT x FROM t GROUP BY ROLLUP (x,)", "SELECT x\nFROM t\nGROUP BY ROLLUP(x)", ""},
		{"SELECT substring(x, 2,) FROM t", "SELECT substring(x, 2)\nFROM t", ""},
		{"SELECT x FROM t ORDER BY x,;", "SELECT x\nFROM t\nORDER BY x", ""},
	} {
		t.Run(tc.input, func(t *testing.T) {
			for _, other := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectSnowflake, keywords.DialectBigQuery} {
				if tree, err := gosqlx.ParseWithDialect(tc.input, other); err == nil {
					ast.ReleaseAST(tree)
					// PostgreSQL names a parenthesized join too.
					if other == keywords.DialectPostgreSQL && (strings.Contains(tc.input, "(a JOIN ") ||
						strings.Contains(tc.input, "(b JOIN ") || strings.Contains(tc.input, "(a CROSS JOIN ")) {
						continue
					}
					t.Errorf("%s accepted DuckDB syntax", other)
				}
			}
			// SQL and Transpile write compact clauses and uppercase LAMBDA.
			compact := strings.ReplaceAll(strings.ReplaceAll(tc.formatted, "\n", " "), "lambda ", "LAMBDA ")
			var shape any
			for _, q := range []string{tc.input, tc.formatted, compact} {
				tree, err := gosqlx.ParseWithDialect(q, d)
				if err != nil {
					t.Fatalf("parse %s: %v", q, err)
				}
				defer ast.ReleaseAST(tree)
				got := dialectConstructTreeShape(t, tree)
				if shape == nil {
					shape = got
				} else if !reflect.DeepEqual(shape, got) {
					t.Errorf("changed tree after rendering %q: got %#v, want %#v", q, got, shape)
				}
				if sql := tree.SQL(); sql != compact {
					t.Errorf("SQL() = %q, want %q", sql, compact)
				}
				wantFormat := tc.formatted
				if q == compact {
					// Default formatting preserves the case of the LAMBDA keyword.
					wantFormat = strings.ReplaceAll(wantFormat, "lambda ", "LAMBDA ")
				}
				if out, err := gosqlx.FormatWithDialect(q, gosqlx.DefaultFormatOptions(), d); err != nil || out != wantFormat {
					t.Errorf("format %q = %q (%v), want %q", q, out, err, wantFormat)
				}
			}
			want := tc.transpiled
			if want == "" {
				want = compact
			}
			if out, err := gosqlx.Transpile(tc.input, d, d); err != nil || out != want {
				t.Errorf("transpile = %q (%v), want %q", out, err, want)
			}
		})
	}
}
