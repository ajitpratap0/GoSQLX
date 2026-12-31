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

// TestGroupByAliasKeys pins the select-list alias GROUP BY keys (#1042).
//
// From PostgreSQL, MySQL, MariaDB, SQLite and Oracle a bare GROUP BY name is
// copied: those engines read it as a column of the FROM tables first, and
// transpile cannot see the tables. Live, with p(id INT PRIMARY KEY, name)
// holding (1,'x'),(2,'x'),(3,'y'), SELECT name AS id, COUNT(*) FROM p
// GROUP BY id returns three groups on PostgreSQL 17 and MySQL 8.4; written
// as GROUP BY name it returned two on SQL Server. Copied, SQL Server reads
// the same column, or rejects the alias (error 207) when the source meant
// it, so the result is never a different grouping.
//
// ClickHouse reads the name as the alias first, so from ClickHouse the key
// is written as the aliased expression for every target (resolved in
// clickhouse_alias.go): live, SELECT b AS a, SUM(v) FROM t GROUP BY a
// grouped by t.b on ClickHouse 26.11, but by t.a (or failed) on PostgreSQL,
// MySQL, MariaDB, SQLite and Oracle when copied.
func TestGroupByAliasKeys(t *testing.T) {
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		// Copied: the source reads a column of that name first.
		{`SELECT name AS id, COUNT(*) AS c FROM p GROUP BY id`, pg, ms,
			`SELECT name AS id, COUNT(*) AS c FROM p GROUP BY id`},
		{`SELECT name AS id, COUNT(*) AS c FROM p GROUP BY id`, my, ms,
			`SELECT name AS id, COUNT(*) AS c FROM p GROUP BY id`},
		{`SELECT f(a) AS x, count(*) AS a FROM t GROUP BY x`, my, ms,
			`SELECT f(a) AS x, count(*) AS a FROM t GROUP BY x`},
		{`SELECT a AS x, SUM(v) AS s FROM t GROUP BY ROLLUP(x)`, pg, ms,
			`SELECT a AS x, SUM(v) AS s FROM t GROUP BY ROLLUP(x)`},
		{`SELECT a AS x, SUM(v) AS s FROM t GROUP BY x WITH ROLLUP`, my, ms,
			`SELECT a AS x, SUM(v) AS s FROM t GROUP BY x WITH ROLLUP`},
		{`SELECT a AS x, b, SUM(v) FROM t GROUP BY (x, b)`, pg, ms,
			`SELECT a AS x, b, SUM(v) FROM t GROUP BY x, b`},
		{`SELECT a AS x, SUM(v) AS s FROM t GROUP BY x`, ms, pg, `SELECT a AS x, SUM(v) AS s FROM t GROUP BY x`},
		{`SELECT a AS x, SUM(v) AS s FROM t GROUP BY x`, my, pg, `SELECT a AS x, SUM(v) AS s FROM t GROUP BY x`},

		// ClickHouse: the key is the expression, whether or not the SELECT
		// shows a column of that name.
		{`SELECT b AS a, SUM(v) AS s FROM t GROUP BY a`, ch, pg, `SELECT b AS a, SUM(v) AS s FROM t GROUP BY b`},
		{`SELECT b AS a, SUM(v) AS s FROM t GROUP BY a`, ch, my, `SELECT b AS a, SUM(v) AS s FROM t GROUP BY b`},
		{`SELECT b AS a, SUM(v) AS s FROM t GROUP BY a`, ch, mar, `SELECT b AS a, SUM(v) AS s FROM t GROUP BY b`},
		{`SELECT b AS a, SUM(v) AS s FROM t GROUP BY a`, ch, sl, `SELECT b AS a, SUM(v) AS s FROM t GROUP BY b`},
		{`SELECT b AS a, SUM(v) AS s FROM t GROUP BY a`, ch, ora, `SELECT b AS a, SUM(v) AS s FROM t GROUP BY b`},
		{`SELECT b AS a, SUM(v) AS s FROM t GROUP BY a`, ch, ms, `SELECT b AS a, SUM(v) AS s FROM t GROUP BY b`},
		{`SELECT b AS a, SUM(v) AS s FROM t GROUP BY ROLLUP(a)`, ch, pg, `SELECT b AS a, SUM(v) AS s FROM t GROUP BY ROLLUP(b)`},
		{`SELECT b AS a, SUM(v) AS s FROM t GROUP BY a WITH ROLLUP`, ch, my, `SELECT b AS a, SUM(v) AS s FROM t GROUP BY b WITH ROLLUP`},
		{`SELECT b AS a, SUM(v) AS s FROM t GROUP BY a WITH ROLLUP`, ch, pg, `SELECT b AS a, SUM(v) AS s FROM t GROUP BY ROLLUP(b)`},
		{`SELECT x % 2 AS x, count() FROM t GROUP BY x`, ch, pg, `SELECT x % 2 AS x, COUNT(*) FROM t GROUP BY x % 2`},
		{`SELECT t.*, b AS a FROM t GROUP BY a`, ch, pg, `SELECT t.*, b AS a FROM t GROUP BY b`},
		{`SELECT toDate(ts) AS d, count() FROM t GROUP BY d`, ch, pg, `SELECT CAST(ts AS DATE) AS d, COUNT(*) FROM t GROUP BY CAST(ts AS DATE)`},
		{`SELECT toDate(ts) AS d, count() FROM t GROUP BY d`, ch, ms, `SELECT CAST(ts AS DATE) AS d, COUNT(*) FROM t GROUP BY CAST(ts AS DATE)`},
		// A constant that is not a literal groups by its value outside SQL
		// Server.
		{`SELECT now() AS n, count() FROM t GROUP BY n`, ch, pg, `SELECT now() AS n, COUNT(*) FROM t GROUP BY now()`},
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
