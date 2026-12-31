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
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// TestClickHouseAliasReferences pins the ClickHouse select-list alias
// references (#1042). ClickHouse reads a name that is a select-list alias as
// the alias everywhere in the SELECT (select list, WHERE, JOIN ON, GROUP BY
// expressions, HAVING, window specs, ORDER BY expressions), except inside
// the alias's own expression, where it is the column. PostgreSQL, MySQL,
// MariaDB, SQLite and SQL Server read the column there (or report an unknown
// column), so each such reference is written as the aliased expression.
// A bare ORDER BY key is kept: every engine reads it as the alias. A bare
// GROUP BY key is not: the other engines read a GROUP BY name as a table
// column first. Each pair was run on the live engines (ClickHouse source,
// PostgreSQL 17 and SQL Server output) with the same rows.
func TestClickHouseAliasReferences(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		to   keywords.SQLDialect
		want string
	}{
		{"group by expression, name also a column", `SELECT x % 3 AS x, count(*) AS c FROM t GROUP BY x, x + 1`, pg,
			`SELECT x % 3 AS x, count(*) AS c FROM t GROUP BY x % 3, x % 3 + 1`},
		{"group by expression, alias only", `SELECT a + 1 AS k, count(*) AS c FROM t GROUP BY k, k * 2`, pg,
			`SELECT a + 1 AS k, count(*) AS c FROM t GROUP BY a + 1, (a + 1) * 2`},
		{"group by expression, alias only, sql server", `SELECT a + 1 AS k, count(*) AS c FROM t GROUP BY k, k * 2`, ms,
			`SELECT a + 1 AS k, count(*) AS c FROM t GROUP BY a + 1, (a + 1) * 2`},
		{"group by inside rollup", `SELECT a + 1 AS k, count(*) AS c FROM t GROUP BY ROLLUP(k * 2)`, pg,
			`SELECT a + 1 AS k, count(*) AS c FROM t GROUP BY ROLLUP((a + 1) * 2)`},
		{"having", `SELECT x % 2 AS x, count(*) AS c FROM t GROUP BY x HAVING x > 0`, pg,
			`SELECT x % 2 AS x, count(*) AS c FROM t GROUP BY x % 2 HAVING x % 2 > 0`},
		{"having, aggregate alias", `SELECT a, sum(v) AS x FROM t GROUP BY a HAVING x > 20`, pg,
			`SELECT a, sum(v) AS x FROM t GROUP BY a HAVING sum(v) > 20`},
		{"order by bare key kept", `SELECT x % 2 AS x, a FROM t ORDER BY x, a`, pg,
			`SELECT x % 2 AS x, a FROM t ORDER BY x, a`},
		{"order by expression", `SELECT x % 2 AS x, a FROM t ORDER BY x * -1, a`, pg,
			`SELECT x % 2 AS x, a FROM t ORDER BY x % 2 * -1, a`},
		{"where", `SELECT x % 2 AS x, a FROM t WHERE x = 1`, pg,
			`SELECT x % 2 AS x, a FROM t WHERE x % 2 = 1`},
		{"select list", `SELECT x % 2 AS x, x + 100 AS y FROM t`, pg,
			`SELECT x % 2 AS x, x % 2 + 100 AS y FROM t`},
		{"bare select-list reference keeps its name", `SELECT a + 1 AS k, k FROM t`, pg,
			`SELECT a + 1 AS k, a + 1 AS k FROM t`},
		{"alias of an alias", `SELECT a + 1 AS k, k * 2 AS m, count(*) AS c FROM t GROUP BY m`, ms,
			`SELECT a + 1 AS k, (a + 1) * 2 AS m, count(*) AS c FROM t GROUP BY (a + 1) * 2`},
		{"alias of an aggregate in the select list", `SELECT a, sum(v) AS s, s * 2 AS d FROM t GROUP BY a`, pg,
			`SELECT a, sum(v) AS s, sum(v) * 2 AS d FROM t GROUP BY a`},
		{"window spec", `SELECT x % 2 AS x, sum(v) OVER (PARTITION BY x) AS s FROM t`, pg,
			`SELECT x % 2 AS x, sum(v) OVER (PARTITION BY x % 2) AS s FROM t`},
		{"join condition", `SELECT t.a + 1 AS k FROM t JOIN u ON u.v = k`, pg,
			`SELECT t.a + 1 AS k FROM t INNER JOIN u ON u.v = t.a + 1`},
		{"every select of the statement", `WITH d AS (SELECT a + 1 AS k FROM t WHERE k > 1) SELECT k FROM d`, pg,
			`WITH d AS (SELECT a + 1 AS k FROM t WHERE a + 1 > 1) SELECT k FROM d`},
		{"set operation branch", `SELECT a + 1 AS k FROM t WHERE k > 1 UNION ALL SELECT b FROM u`, pg,
			`SELECT a + 1 AS k FROM t WHERE a + 1 > 1 UNION ALL SELECT b FROM u`},
		{"a subquery's own aliases", `SELECT (SELECT a + 1 AS k FROM u WHERE k > 1) AS n FROM t`, pg,
			`SELECT (SELECT a + 1 AS k FROM u WHERE a + 1 > 1) AS n FROM t`},
		{"delimited names", "SELECT a + 1 AS `k` FROM t WHERE `k` > 1", pg,
			`SELECT a + 1 AS k FROM t WHERE a + 1 > 1`},
		{"alias of a column", `SELECT b AS a, count() FROM t WHERE a > 1 GROUP BY a`, pg,
			`SELECT b AS a, COUNT(*) FROM t WHERE b > 1 GROUP BY b`},
		{"alias of a column, name shown to be a column", `SELECT b AS a, count() FROM t WHERE t.a > 1 GROUP BY a`, pg,
			`SELECT b AS a, COUNT(*) FROM t WHERE t.a > 1 GROUP BY b`},
		{"cube, sql server", `SELECT a + 1 AS k, count() FROM t GROUP BY CUBE(k)`, ms,
			`SELECT a + 1 AS k, COUNT(*) FROM t GROUP BY CUBE(a + 1)`},
		{"grouping sets, sql server", `SELECT a + 1 AS k, count() FROM t GROUP BY GROUPING SETS ((k), ())`, ms,
			`SELECT a + 1 AS k, COUNT(*) FROM t GROUP BY GROUPING SETS((a + 1), ())`},
		{"row key, sql server", `SELECT a + 1 AS k, b, count() FROM t GROUP BY (k, b)`, ms,
			`SELECT a + 1 AS k, b, COUNT(*) FROM t GROUP BY a + 1, b`},
		{"window order by", `SELECT x % 2 AS x, v, row_number() OVER (ORDER BY x, v) AS rn FROM t`, pg,
			`SELECT x % 2 AS x, v, row_number() OVER (ORDER BY x % 2, v) AS rn FROM t`},
		{"named window", `SELECT x % 2 AS x, count() FROM t GROUP BY x WINDOW w AS (PARTITION BY x)`, pg,
			`SELECT x % 2 AS x, COUNT(*) FROM t GROUP BY x % 2 WINDOW w AS (PARTITION BY x % 2)`},
		{"qualify", `SELECT x % 2 AS x, row_number() OVER (ORDER BY v) AS rn FROM t QUALIFY x = 1`, sf,
			`SELECT x % 2 AS x, row_number() OVER (ORDER BY v) AS rn FROM t QUALIFY x % 2 = 1`},
		{"a AS a names the column", `SELECT a AS a, count() FROM t WHERE a > 1 GROUP BY a`, ms,
			`SELECT a AS a, COUNT(*) FROM t WHERE a > 1 GROUP BY a`},
		// ClickHouse rejects one name for two different expressions (Code
		// 179, MULTIPLE_EXPRESSIONS_FOR_ALIAS) and reads one name given twice
		// to the same expression as that alias (live, ClickHouse 26.11).
		{"a name given to two aliases is left alone", `SELECT a + 1 AS k, k + 1 AS k FROM t WHERE k > 1`, pg,
			`SELECT a + 1 AS k, k + 1 AS k FROM t WHERE k > 1`},
		{"a name given twice to the same expression", `SELECT n + 1 AS x, n + 1 AS x FROM t WHERE x > 1`, pg,
			`SELECT n + 1 AS x, n + 1 AS x FROM t WHERE n + 1 > 1`},
		// PostgreSQL reads a bare DISTINCT ON key as the output column, as in
		// ORDER BY, and a name inside an expression as the input column
		// (live, PostgreSQL 17).
		{"distinct on expression", `SELECT DISTINCT ON (x + 0) abs(n) AS x, n FROM t ORDER BY x + 0, n`, pg,
			`SELECT DISTINCT ON (abs(n) + 0) abs(n) AS x, n FROM t ORDER BY abs(n) + 0, n`},
		{"distinct on bare key kept", `SELECT DISTINCT ON (x) abs(n) AS x, n FROM t ORDER BY x, n`, pg,
			`SELECT DISTINCT ON (x) abs(n) AS x, n FROM t ORDER BY x, n`},
		{"distinct on column key", `SELECT DISTINCT ON (n, x * 2) abs(n) AS x, n FROM t ORDER BY n`, pg,
			`SELECT DISTINCT ON (n, abs(n) * 2) abs(n) AS x, n FROM t ORDER BY n`},
		// A nondeterministic call is evaluated once per row in ClickHouse
		// however often its alias is read; a bare ORDER BY key copies no call.
		{"nondeterministic alias read only as an ORDER BY key", `SELECT rand() AS r, a FROM t ORDER BY r`, pg,
			`SELECT rand() AS r, a FROM t ORDER BY r`},

		// Not references to the alias.
		{"qualified name is the column", `SELECT x % 2 AS x FROM t WHERE t.x = 1`, pg,
			`SELECT x % 2 AS x FROM t WHERE t.x = 1`},
		{"names are case-sensitive", `SELECT a + 1 AS K FROM t WHERE k > 1`, pg,
			`SELECT a + 1 AS K FROM t WHERE k > 1`},
		{"a subquery resolves its own names", `SELECT x % 2 AS x, (SELECT count(*) FROM u WHERE u.v > x) AS n FROM t`, pg,
			`SELECT x % 2 AS x, (SELECT count(*) FROM u WHERE u.v > x) AS n FROM t`},
		{"a GROUP BY key is the expression even when no column shows", `SELECT toDate(ts) AS d, count() FROM t GROUP BY d`, pg,
			`SELECT CAST(ts AS DATE) AS d, COUNT(*) FROM t GROUP BY CAST(ts AS DATE)`},
		{"ClickHouse to ClickHouse is unchanged", `SELECT x % 2 AS x, a FROM t WHERE x = 1`, ch,
			`SELECT x % 2 AS x, a FROM t WHERE x = 1`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Transpile(tc.sql, ch, tc.to)
			if err != nil || got != tc.want {
				t.Errorf("clickhouse -> %s %q:\n got  %q, %v\n want %q", tc.to, tc.sql, got, err, tc.want)
			}
		})
	}
}

// TestClickHouseAliasReferencesRefused pins the references that cannot be
// written as the aliased expression (#1042): an aggregate, window function
// or subquery in GROUP BY (ClickHouse: ILLEGAL_AGGREGATION), an aggregate or
// window function in WHERE or JOIN ON, a window function in HAVING, a
// constant as a bare GROUP BY key (a literal is a select-list position or
// an invalid key elsewhere; SQL Server rejects any key without a column,
// error 164), and aliases that refer to each other. ClickHouse rejects
// some such cycles (SELECT x + 1 AS y, y * 2 AS x: UNKNOWN_IDENTIFIER) and
// runs others its own way (SELECT a AS b, b AS a returns t.b, t.a, live),
// so no cycle has a faithful translation.
func TestClickHouseAliasReferencesRefused(t *testing.T) {
	cases := []struct {
		sql       string
		to        keywords.SQLDialect
		construct string
	}{
		{`SELECT sum(v) AS x FROM t GROUP BY x`, pg, `ClickHouse alias x of an aggregate, window function or subquery in GROUP BY`},
		{`SELECT a, sum(v) AS s FROM t GROUP BY a, s + 1`, my, `ClickHouse alias s of an aggregate, window function or subquery in GROUP BY`},
		{`SELECT a, countIf(v > 1) AS s FROM t GROUP BY a, s`, pg, `ClickHouse alias s of an aggregate, window function or subquery in GROUP BY`},
		{`SELECT (SELECT max(b) FROM u) AS x, count() FROM t GROUP BY x`, ms, `ClickHouse alias x of an aggregate, window function or subquery in GROUP BY`},
		{`SELECT sum(v) AS s FROM t WHERE s > 1`, pg, `ClickHouse alias s of an aggregate or window function in WHERE`},
		{`SELECT t.a, sum(v) AS s FROM t JOIN u ON u.v = s GROUP BY t.a`, pg, `ClickHouse alias s of an aggregate or window function in JOIN ... ON`},
		{`SELECT a, row_number() OVER (ORDER BY a) AS r FROM t GROUP BY a HAVING r > 1`, pg, `ClickHouse alias r of a window function in HAVING`},
		{`SELECT 'k' AS x, count() FROM t GROUP BY x`, ms, `ClickHouse alias x of a constant as a GROUP BY key`},
		{`SELECT 'k' AS x, count() FROM t GROUP BY x`, pg, `ClickHouse alias x of a constant as a GROUP BY key`},
		{`SELECT -1 AS x, count() FROM t GROUP BY ROLLUP(x)`, my, `ClickHouse alias x of a constant as a GROUP BY key`},
		{`SELECT (2) AS x, count() FROM t GROUP BY x`, ora, `ClickHouse alias x of a constant as a GROUP BY key`},
		{`SELECT now() AS x, count() FROM t GROUP BY x`, ms, `ClickHouse alias x of a constant as a GROUP BY key`},
		{`SELECT x + 1 AS y, y * 2 AS x FROM t`, pg, `ClickHouse aliases that refer to each other (x, y)`},
		{`SELECT a AS b, b AS a FROM t`, my, `ClickHouse aliases that refer to each other (a, b)`},
		// ClickHouse computes rand() AS r once per row, so WHERE r < 5 and
		// r + 0 read the value the row shows (live, ClickHouse 26.11); each
		// copy of the call would draw a new one.
		{`SELECT rand() % 10 AS r, r + 0 AS s FROM t WHERE r < 5`, pg, `ClickHouse alias r of a nondeterministic function read elsewhere in the SELECT`},
		{`SELECT generateUUIDv4() AS u, count() FROM t GROUP BY u`, ms, `ClickHouse alias u of a nondeterministic function read elsewhere in the SELECT`},
		{`SELECT a, randCanonical() AS r FROM t WHERE r > 0.5`, my, `ClickHouse alias r of a nondeterministic function read elsewhere in the SELECT`},
		{`SELECT a + 1 AS k, now() + rand() AS r, k + r AS s FROM t`, pg, `ClickHouse alias r of a nondeterministic function read elsewhere in the SELECT`},
		{`SELECT rand() AS r, r FROM t`, pg, `ClickHouse alias r of a nondeterministic function read elsewhere in the SELECT`},
		{`SELECT DISTINCT ON (r + 1) rand() AS r FROM t`, pg, `ClickHouse alias r of a nondeterministic function read elsewhere in the SELECT`},
	}
	for _, tc := range cases {
		got, err := Transpile(tc.sql, ch, tc.to)
		var uc *UnsupportedConstructError
		if !errors.As(err, &uc) {
			t.Errorf("clickhouse -> %s %q: got %q, %v; want a refusal", tc.to, tc.sql, got, err)
			continue
		}
		if uc.Construct != tc.construct || uc.Target != tc.to || uc.Pos.Line == 0 || uc.Hint == "" {
			t.Errorf("clickhouse -> %s %q: got %q (target %s, pos %v, hint %q), want %q",
				tc.to, tc.sql, uc.Construct, uc.Target, uc.Pos, uc.Hint, tc.construct)
		}
		if !strings.Contains(err.Error(), "ClickHouse reads") || strings.Contains(err.Error(), "unknown identifier") {
			t.Errorf("clickhouse -> %s %q: message %q, want the reason", tc.to, tc.sql, err.Error())
		}
	}
}

// TestClickHouseAliasReferencedProbe pins aliasReferenced, the check that
// lets resolveSelectAliases skip a SELECT whose aliases are only output
// names: it must report every site the resolution rewrites, and nothing
// for a bare ORDER BY key, the alias's own expression, a qualified name or
// a subquery's names.
func TestClickHouseAliasReferencedProbe(t *testing.T) {
	cases := []struct {
		sql  string
		want bool
	}{
		{`SELECT a + 1 AS x FROM t`, false},
		{`SELECT count() AS c FROM t ORDER BY c DESC`, false},
		{`SELECT x % 2 AS x FROM t`, false},
		{`SELECT a + 1 AS x FROM t WHERE t.x > 1`, false},
		{`SELECT a + 1 AS x FROM t WHERE b IN (SELECT x FROM u)`, false},
		{`SELECT a + 1 AS x, x * 2 AS y FROM t`, true},
		{`SELECT a + 1 AS x, x FROM t`, true},
		{`SELECT a + 1 AS x, abs(x) FROM t`, true},
		{`SELECT a + 1 AS x FROM t WHERE x > 1`, true},
		{`SELECT t.a + 1 AS x FROM t JOIN u ON u.v = x`, true},
		{`SELECT a + 1 AS x, count() FROM t GROUP BY x`, true},
		{`SELECT a + 1 AS x, count() FROM t GROUP BY ROLLUP(x)`, true},
		{`SELECT a + 1 AS x, count() FROM t GROUP BY x + 1`, true},
		{`SELECT a AS x, count() AS c FROM t GROUP BY a HAVING c > 1`, true},
		{`SELECT a AS x, row_number() OVER (PARTITION BY x) FROM t`, true},
		{`SELECT a + 1 AS x FROM t ORDER BY x + 1`, true},
		{`SELECT DISTINCT ON (x) a + 1 AS x FROM t`, false},
		{`SELECT DISTINCT ON (x + 1) a + 1 AS x FROM t`, true},
	}
	for _, tc := range cases {
		tree, err := parser.ParseWithDialect(tc.sql, ch)
		if err != nil {
			t.Fatalf("%q: %v", tc.sql, err)
		}
		s, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok {
			t.Fatalf("%q: got %T", tc.sql, tree.Statements[0])
		}
		if got := aliasReferenced(s); got != tc.want {
			t.Errorf("aliasReferenced(%q) = %v, want %v", tc.sql, got, tc.want)
		}
		ast.ReleaseAST(tree)
	}
}

// TestClickHouseAliasNestedSelects pins the order of the alias walk: every
// SELECT is resolved, inner SELECTs before the SELECT holding them, and a
// statement without select-list aliases is walked without allocating.
func TestClickHouseAliasNestedSelects(t *testing.T) {
	got, err := Transpile(`SELECT y + 1 AS z FROM (SELECT a * 2 AS y FROM t WHERE y > 1) AS s `+
		`WHERE z IN (SELECT b - 1 AS w FROM u GROUP BY w)`, ch, pg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"WHERE a * 2 > 1", "GROUP BY b - 1", "WHERE y + 1 IN"} {
		if !strings.Contains(got, want) {
			t.Errorf("output %q lacks %q", got, want)
		}
	}
	if raceDetector {
		return // the race detector allocates on its own
	}
	tree, err := parser.ParseWithDialect(`SELECT a, b FROM t JOIN (SELECT c FROM u WHERE c IN (SELECT d FROM v)) AS s ON s.c = t.a WHERE a > 1`, ch)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	stmt := tree.Statements[0]
	if n := testing.AllocsPerRun(20, func() { _ = (&aliasResolver{to: pg}).resolveClickHouseAliases(stmt) }); n != 0 {
		t.Errorf("resolveClickHouseAliases without aliases: %v allocs, want 0", n)
	}
}

// TestClickHouseAliasExpansionBounded pins the bound on alias expansion: each
// alias in a chain that reads the previous one twice doubles the expression,
// so a chain of a few dozen aliases would expand to billions of nodes. Past
// maxAliasNodes the SELECT is refused before the copy is made.
func TestClickHouseAliasExpansionBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("SELECT a AS a0")
	const depth = 40
	for i := 1; i <= depth; i++ {
		fmt.Fprintf(&b, ", a%d + a%d AS a%d", i-1, i-1, i)
	}
	fmt.Fprintf(&b, " FROM t WHERE a%d > 0", depth)
	got, err := Transpile(b.String(), ch, pg)
	var uc *UnsupportedConstructError
	if !errors.As(err, &uc) {
		t.Fatalf("got %q, %v; want a refusal", got, err)
	}
	if !strings.Contains(uc.Construct, "expands to more than") || uc.Pos.Line == 0 || uc.Hint == "" {
		t.Errorf("got construct %q (pos %v, hint %q)", uc.Construct, uc.Pos, uc.Hint)
	}
	// A short chain still expands.
	got, err = Transpile(`SELECT a AS a0, a0 + a0 AS a1, a1 + a1 AS a2 FROM t WHERE a2 > 0`, ch, pg)
	if want := `SELECT a AS a0, a + a AS a1, a + a + (a + a) AS a2 FROM t WHERE a + a + (a + a) > 0`; err != nil || got != want {
		t.Errorf("got %q, %v; want %q", got, err, want)
	}
}

// TestClickHouseAliasCopyBudget pins the bound on the nodes the references
// of one SELECT copy: each reference to a large alias copies it, so many
// references are refused like one oversized alias, both for references
// (WHERE) and for the expanded select-list expressions of other aliases.
func TestClickHouseAliasCopyBudget(t *testing.T) {
	big := "a" + strings.Repeat(" + a", 1500) // about 3,000 nodes
	cases := []string{
		"SELECT " + big + " AS k FROM t WHERE k > 1 AND k < 9 AND k <> 5 AND k <> 6",
		"SELECT " + big + " AS k, k + 1 AS m, k + 2 AS n, k + 3 AS o, k + 4 AS p FROM t",
	}
	for _, sql := range cases {
		got, err := Transpile(sql, ch, pg)
		var uc *UnsupportedConstructError
		if !errors.As(err, &uc) || !strings.Contains(uc.Construct, "expands to more than") || uc.Pos.Line == 0 {
			t.Errorf("%.60s...: got %.60q, %v; want a size refusal", sql, got, err)
		}
	}
}

// TestCloneValueUnsafeFields pins what the expression copy refuses to share:
// a reference in an unexported field, a function or a channel. A map is
// copied.
func TestCloneValueUnsafeFields(t *testing.T) {
	type inner struct{ N int }
	type node struct {
		M      map[string]*inner
		F      func()
		hidden *inner
		plain  int
	}
	src := &node{M: map[string]*inner{"a": {N: 1}}, plain: 2}
	c, ok := cloneValue(reflect.ValueOf(src), map[uintptr]reflect.Value{})
	if !ok {
		t.Fatal("a node without unsafe fields was refused")
	}
	cp, _ := c.Interface().(*node)
	if cp == nil || cp.M["a"] == src.M["a"] || cp.M["a"].N != 1 || cp.plain != 2 {
		t.Fatalf("map not copied deeply: %+v", cp)
	}
	for _, n := range []*node{{hidden: &inner{}}, {F: func() {}}} {
		if _, ok := cloneValue(reflect.ValueOf(n), map[uintptr]reflect.Value{}); ok {
			t.Errorf("%+v: copy reported safe", n)
		}
	}
	type withChan struct{ C chan int }
	if _, ok := cloneValue(reflect.ValueOf(withChan{C: make(chan int)}), map[uintptr]reflect.Value{}); ok {
		t.Error("channel: copy reported safe")
	}
	type withArray struct{ a [1]int }
	arr := withArray{a: [1]int{1}}
	if _, ok := cloneValue(reflect.ValueOf(arr), map[uintptr]reflect.Value{}); ok || arr.a[0] != 1 {
		t.Error("unexported array: copy reported safe")
	}
	if _, ok := cloneExpression(nil); ok {
		t.Error("nil expression: copy reported")
	}
}

// TestClickHouseAliasParameterCopies pins a bind parameter inside an alias
// that the alias rewrite copies. ClickHouse binds only typed {name:Type}
// parameters (a $1 is an unknown identifier there, live ClickHouse 26.11),
// and the parameter stage refuses them for every checked target, so a copy
// never reaches a positional bind; the refusal names the parameter. The
// generic target keeps parameters as written, and {name:Type} binds by name,
// so the copy binds the same value.
func TestClickHouseAliasParameterCopies(t *testing.T) {
	const sql = `SELECT a + {p:UInt8} AS k FROM t WHERE k > 1 GROUP BY k`
	for _, to := range []keywords.SQLDialect{pg, rs, my, mar, sl, ms, ora, sf, bq} {
		got, err := Transpile(sql, ch, to)
		var uc *UnsupportedConstructError
		if !errors.As(err, &uc) || !strings.Contains(err.Error(), "{p:UInt8}") {
			t.Errorf("clickhouse -> %s: got %q, %v; want the parameter refused", to, got, err)
		}
	}
	got, err := Transpile(sql, ch, gen)
	if want := `SELECT a + {p:UInt8} AS k FROM t WHERE a + {p:UInt8} > 1 GROUP BY a + {p:UInt8}`; err != nil || got != want {
		t.Errorf("clickhouse -> generic: got %q, %v; want %q", got, err, want)
	}
}
