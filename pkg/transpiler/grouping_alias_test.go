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

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestClickHouseGroupingFormsTranslated pins the translation of the
// ClickHouse grouping forms (#1042). ClickHouse fills the keys of a subtotal
// row with the type's default value (0, an empty string) unless the key is
// Nullable or group_by_use_nulls = 1, which transpile cannot know; the NULL
// subtotal is the portable meaning, so the forms are translated like those
// of any other source and the difference is documented (CLI_GUIDE, known
// differences).
func TestClickHouseGroupingFormsTranslated(t *testing.T) {
	cases := []struct {
		sql  string
		to   keywords.SQLDialect
		want string
	}{
		{`SELECT a, b, count(*) FROM t GROUP BY a, b WITH ROLLUP`, pg, `SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, b)`},
		{`SELECT a, b, count(*) FROM t GROUP BY a, b WITH CUBE`, ora, `SELECT a, b, count(*) FROM t GROUP BY CUBE(a, b)`},
		{`SELECT a, b, count(*) FROM t GROUP BY a, b WITH ROLLUP`, my, `SELECT a, b, count(*) FROM t GROUP BY a, b WITH ROLLUP`},
		{`SELECT a, b, count(*) FROM t GROUP BY a, b WITH CUBE`, ms, `SELECT a, b, count(*) FROM t GROUP BY a, b WITH CUBE`},
		{`SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, b)`, mar, `SELECT a, b, count(*) FROM t GROUP BY a, b WITH ROLLUP`},
		{`SELECT a, b, count(*) FROM t GROUP BY CUBE(a, b)`, sf, `SELECT a, b, count(*) FROM t GROUP BY CUBE(a, b)`},
		{`SELECT a, b, count(*) FROM t GROUP BY GROUPING SETS ((a), (b))`, pg, `SELECT a, b, count(*) FROM t GROUP BY GROUPING SETS((a), (b))`},
		{`SELECT x FROM (SELECT a AS x, count(*) AS c FROM t GROUP BY a WITH ROLLUP) s`, bq,
			`SELECT x FROM (SELECT a AS x, count(*) AS c FROM t GROUP BY ROLLUP(a)) s`},
	}
	for _, tc := range cases {
		got, err := Transpile(tc.sql, ch, tc.to)
		if err != nil || got != tc.want {
			t.Errorf("clickhouse -> %s %q:\n got  %q, %v\n want %q", tc.to, tc.sql, got, err, tc.want)
		}
	}
	// WITH TOTALS has no equivalent at all.
	_, err := Transpile(`SELECT a, count(*) FROM t GROUP BY a WITH ROLLUP WITH TOTALS`, ch, pg)
	var uc *UnsupportedConstructError
	if !errors.As(err, &uc) || !strings.Contains(uc.Construct, "WITH TOTALS") {
		t.Errorf("WITH ROLLUP WITH TOTALS: got %v; want the WITH TOTALS refusal", err)
	}
}

// TestGroupByAliasKeys pins the select-list alias keys (#1042). SQL Server
// rejects an alias in GROUP BY (error 207, live), so the key is written as
// the aliased expression; each rewritten form below returned the source
// engine's rows on SQL Server. A name the SELECT also uses as a column is
// kept: PostgreSQL, MySQL and SQL Server all read it as the column. A
// ClickHouse alias wins over a column of the same name (live), so there the
// key is written as the expression for every target when the name may be a
// column too.
func TestGroupByAliasKeys(t *testing.T) {
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{`SELECT a AS x, SUM(v) AS s FROM t GROUP BY x`, my, ms,
			`SELECT a AS x, SUM(v) AS s FROM t GROUP BY a`},
		{`SELECT a AS x, SUM(v) AS s FROM t GROUP BY ROLLUP(x)`, pg, ms,
			`SELECT a AS x, SUM(v) AS s FROM t GROUP BY ROLLUP(a)`},
		{`SELECT a AS x, SUM(v) AS s FROM t GROUP BY x WITH ROLLUP`, my, ms,
			`SELECT a AS x, SUM(v) AS s FROM t GROUP BY a WITH ROLLUP`},
		{`SELECT a AS x, b AS y, SUM(v) FROM t GROUP BY CUBE(x, y)`, pg, ms,
			`SELECT a AS x, b AS y, SUM(v) FROM t GROUP BY CUBE(a, b)`},
		{`SELECT a AS x, SUM(v) AS s FROM t GROUP BY GROUPING SETS ((x), ())`, pg, ms,
			`SELECT a AS x, SUM(v) AS s FROM t GROUP BY GROUPING SETS((a), ())`},
		// A row key is written as its columns, then each alias.
		{`SELECT a AS x, b, SUM(v) FROM t GROUP BY (x, b)`, pg, ms,
			`SELECT a AS x, b, SUM(v) FROM t GROUP BY a, b`},
		// The copy is retargeted with the rest of the statement.
		{`SELECT 'a''b' || c AS z, COUNT(*) FROM t GROUP BY z`, pg, ms,
			`SELECT 'a''b' + CAST(c AS NVARCHAR(MAX)) AS z, COUNT(*) FROM t GROUP BY 'a''b' + CAST(c AS NVARCHAR(MAX))`},
		{`SELECT CASE WHEN a > 1 THEN 'hi' ELSE 'lo' END AS k, COUNT(*) FROM t GROUP BY k`, my, ms,
			`SELECT CASE WHEN a > 1 THEN 'hi' ELSE 'lo' END AS k, COUNT(*) FROM t GROUP BY CASE WHEN a > 1 THEN 'hi' ELSE 'lo' END`},
		// An undelimited name matches in any letter case.
		{`SELECT a AS X, SUM(v) FROM t GROUP BY x`, my, ms, `SELECT a AS X, SUM(v) FROM t GROUP BY a`},
		// Every SELECT of the statement.
		{`WITH d AS (SELECT a + 1 AS x, COUNT(*) AS c FROM t GROUP BY x) SELECT x, c FROM d`, pg, ms,
			`WITH d AS (SELECT a + 1 AS x, COUNT(*) AS c FROM t GROUP BY a + 1) SELECT x, c FROM d`},

		// Kept: the name is also a column of the SELECT.
		{`SELECT x + 1 AS x, SUM(v) AS s FROM t GROUP BY x`, pg, ms, `SELECT x + 1 AS x, SUM(v) AS s FROM t GROUP BY x`},
		{`SELECT a AS x, SUM(v) FROM t WHERE x > 0 GROUP BY x`, pg, ms, `SELECT a AS x, SUM(v) FROM t WHERE x > 0 GROUP BY x`},
		{`SELECT *, a AS x FROM t GROUP BY x`, pg, ms, `SELECT *, a AS x FROM t GROUP BY x`},
		// Kept: an alias of what cannot be a GROUP BY key names a column.
		{`SELECT SUM(v) AS x FROM t GROUP BY x`, pg, ms, `SELECT SUM(v) AS x FROM t GROUP BY x`},
		{`SELECT 'k' AS x, SUM(v) FROM t GROUP BY x`, pg, ms, `SELECT 'k' AS x, SUM(v) FROM t GROUP BY x`},
		{`SELECT (SELECT MAX(b) FROM u) AS x, SUM(v) FROM t GROUP BY x`, pg, ms,
			`SELECT (SELECT MAX(b) FROM u) AS x, SUM(v) FROM t GROUP BY x`},
		{`SELECT ROW_NUMBER() OVER (ORDER BY a) AS x FROM t GROUP BY x`, pg, ms,
			`SELECT ROW_NUMBER() OVER (ORDER BY a) AS x FROM t GROUP BY x`},
		// Kept: two aliases of that name are ambiguous.
		{`SELECT a AS x, b AS x FROM t GROUP BY x`, pg, ms, `SELECT a AS x, b AS x FROM t GROUP BY x`},
		// Kept: targets that read an alias key.
		{`SELECT a AS x, SUM(v) AS s FROM t GROUP BY x`, ms, pg, `SELECT a AS x, SUM(v) AS s FROM t GROUP BY x`},
		{`SELECT a AS x, SUM(v) AS s FROM t GROUP BY x`, my, pg, `SELECT a AS x, SUM(v) AS s FROM t GROUP BY x`},

		// ClickHouse: the alias wins over the column x.
		{`SELECT x % 2 AS x, count() FROM t GROUP BY x`, ch, pg, `SELECT x % 2 AS x, COUNT(*) FROM t GROUP BY x % 2`},
		{`SELECT x % 2 AS x, count() FROM t GROUP BY x`, ch, ms, `SELECT x % 2 AS x, COUNT(*) FROM t GROUP BY x % 2`},
		{`SELECT t.*, b AS a FROM t GROUP BY a`, ch, pg, `SELECT t.*, b AS a FROM t GROUP BY b`},
		// A name that is only an alias is read as the alias there too.
		{`SELECT toDate(ts) AS d, count() FROM t GROUP BY d`, ch, pg, `SELECT toDate(ts) AS d, COUNT(*) FROM t GROUP BY d`},
		{`SELECT toDate(ts) AS d, count() FROM t GROUP BY d`, ch, ms, `SELECT toDate(ts) AS d, COUNT(*) FROM t GROUP BY toDate(ts)`},
	}
	for _, tc := range cases {
		got, err := Transpile(tc.sql, tc.from, tc.to)
		if err != nil || got != tc.want {
			t.Errorf("%s -> %s %q:\n got  %q, %v\n want %q", tc.from, tc.to, tc.sql, got, err, tc.want)
		}
	}
}

// TestCloneExpressionIndependent checks that an alias key copy shares no
// node with the select-list expression, so both can go back to the pools.
func TestCloneExpressionIndependent(t *testing.T) {
	lit := &ast.LiteralValue{Value: "x", Type: "string"}
	lit.EnsureExtras().Prefix = "N"
	orig := &ast.BinaryExpression{
		Left:     &ast.FunctionCall{Name: "f", Arguments: []ast.Expression{&ast.Identifier{Name: "a"}, lit}},
		Operator: "+",
		Right:    &ast.Identifier{Name: "b", Table: "t"},
	}
	c, ok := cloneExpression(orig)
	if !ok {
		t.Fatal("cloneExpression refused a plain expression")
	}
	cb, ok := c.(*ast.BinaryExpression)
	if !ok || cb == orig || cb.SQL() != orig.SQL() {
		t.Fatalf("clone %T %v is not an equal copy of %v", c, c, orig)
	}
	seen := map[ast.Node]bool{}
	ast.Inspect(orig, func(n ast.Node) bool {
		if n != nil {
			seen[n] = true
		}
		return true
	})
	ast.Inspect(cb, func(n ast.Node) bool {
		if n != nil && seen[n] {
			t.Errorf("clone shares node %T", n)
		}
		return true
	})
	cf, ok := cb.Left.(*ast.FunctionCall)
	if !ok {
		t.Fatalf("clone left is %T", cb.Left)
	}
	cl, ok := cf.Arguments[1].(*ast.LiteralValue)
	if !ok {
		t.Fatalf("clone argument is %T", cf.Arguments[1])
	}
	cl.EnsureExtras().Prefix = "X"
	if lit.DialectExtras().Prefix != "N" {
		t.Error("the copy's literal metadata is shared with the original")
	}
}
