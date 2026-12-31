// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func rejectFaithful(t *testing.T, sql string, dialects ...keywords.SQLDialect) {
	t.Helper()
	for _, d := range dialects {
		if tree, err := parseIn(d, sql); err == nil {
			t.Errorf("%s accepted %s as %s", d, sql, tree.SQL())
			ast.ReleaseAST(tree)
		}
	}
}

func TestFaithfulOperators(t *testing.T) {
	for _, op := range []string{"~~", "~~*", "!~~", "!~~*", "?-", "?-|", "?||", "?#"} {
		sql := "SELECT a " + op + " b FROM t"
		tree := parseWith(t, sql, keywords.DialectPostgreSQL)
		b, ok := tree.Statements[0].(*ast.SelectStatement).Columns[0].(*ast.BinaryExpression)
		if !ok || b.Operator != op || !strings.Contains(tree.SQL(), op) {
			t.Errorf("%s: %#v -> %s", sql, b, tree.SQL())
		}
		if op == "~~" || op == "!~~" || op == "?-" {
			rejectFaithful(t, sql, "mysql", "sqlserver", "clickhouse", "sqlite", "generic")
		}
	}
	tree := parseWith(t, "SELECT a ~ ~b, a ? -b FROM t", "postgresql")
	if strings.Contains(tree.SQL(), "~~") || strings.Contains(tree.SQL(), "?-") {
		t.Error(tree.SQL())
	}
}

func TestFaithfulNames(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{"postgresql", `SELECT "normalize"(a), "left"(a, 1), "greatest"(a, b) FROM t`},
		{"clickhouse", "SELECT \"аб\", `字段` FROM t"},
		{"clickhouse", "SHOW COLUMNS FROM `tab.with.dots`"},
		{"mysql", "SHOW INDEX FROM db.`tab.with.dots`"},
		{"clickhouse", "ALTER TABLE t UPDATE `info.id` = 1 WHERE 1"},
		{"clickhouse", "SELECT * FROM t AS global CROSS JOIN u AS paste"},
		{"sqlserver", "SELECT * FROM t AS start WITH (NOLOCK)"},
		{"sqlserver", "SELECT * FROM srv...t"},
	} {
		tree := parseWith(t, tc.sql, tc.dialect)
		for _, s := range formatterOutputs(tree) {
			if !strings.EqualFold(strings.TrimSuffix(strings.Join(strings.Fields(s), " "), ";"), tc.sql) {
				t.Errorf("%s -> %s", tc.sql, s)
			}
		}
	}
	tree := parseWith(t, "ALTER TABLE t UPDATE `info.id` = 1, info.id = 2 WHERE 1", "clickhouse")
	a := tree.Statements[0].(*ast.AlterStatement).Operation.(*ast.AlterTableOperation).Assignments
	one, two := a[0].Column.(*ast.Identifier), a[1].Column.(*ast.Identifier)
	if one.Name != "info.id" || !one.Quotes.Part(0) || two.Table != "info" || two.Name != "id" {
		t.Fatalf("%#v, %#v", one, two)
	}
	rejectFaithful(t, "SELECT * FROM srv...t", "postgresql", "mysql", "clickhouse")
	rejectFaithful(t, "ALTER TABLE t UPDATE `info.id` = 1 WHERE 1", "mysql", "sqlserver")
}

func TestFaithfulClickHouseExpressions(t *testing.T) {
	const query = "SELECT medianGK()(x), count() FROM t WHERE x GLOBAL NOT IN ()"
	tree := parseWith(t, query, "clickhouse")
	s := tree.Statements[0].(*ast.SelectStatement)
	f := s.Columns[0].(*ast.FunctionCall)
	if f.Parameters == nil || len(f.Parameters) != 0 || len(f.Arguments) != 1 || s.Columns[1].(*ast.FunctionCall).Parameters != nil {
		t.Error(tree.SQL())
	}
	if in := s.Where.(*ast.InExpression); !in.Global || !in.Not || len(in.List) > 0 {
		t.Error(in)
	}
	for _, out := range formatterOutputs(tree) {
		if !strings.EqualFold(strings.TrimSuffix(strings.Join(strings.Fields(out), " "), ";"), query) {
			t.Errorf("%s -> %s", query, out)
		}
	}
	rejectFaithful(t, "SELECT * REPLACE (x+1 AS x) EXCEPT (y) FROM t", "bigquery")
	rejectFaithful(t, "SELECT * REPLACE (x+1 AS x) EXCLUDE (y) FROM t", "snowflake")
	const modifiers = "SELECT * REPLACE (a + 1 AS a) EXCEPT (b) APPLY (sum) FROM t"
	tree = parseWith(t, modifiers, "clickhouse")
	outer := tree.Statements[0].(*ast.SelectStatement).Columns[0].(*ast.StarExpression)
	inner := outer.Star.(*ast.StarExpression)
	if len(inner.Replace) != 1 || len(outer.Exclude) != 1 || len(outer.Apply) != 1 || tree.SQL() != modifiers {
		t.Fatalf("order: %s", tree.SQL())
	}
	for _, q := range []string{modifiers, "SELECT * FROM t WHERE x GLOBAL IN ()", "SELECT medianGK()(x) FROM t"} {
		rejectFaithful(t, q, "postgresql", "mysql", "sqlite", "sqlserver", "bigquery", "snowflake")
	}
}

func TestFaithfulEngineArguments(t *testing.T) {
	const sql = "CREATE TABLE t (a UInt8) ENGINE = S3(c, filename = currentDatabase() || 'x')"
	tree := parseWith(t, sql, "clickhouse")
	opt := &tree.Statements[0].(*ast.CreateTableStatement).Options[0]
	if opt.Value != "S3" || opt.ValueKind != ast.TableOptionCall || len(opt.Children()) != 2 {
		t.Fatalf("%+v", opt)
	}
	eq := opt.ValueArgs[1].(*ast.BinaryExpression)
	concat := eq.Right.(*ast.BinaryExpression)
	if eq.Operator != "=" || concat.Operator != "||" {
		t.Error(tree.SQL())
	}
	concat.Right.(*ast.LiteralValue).Value = "y"
	for _, out := range formatterOutputs(tree) {
		if !strings.Contains(out, "currentDatabase() || 'y'") {
			t.Errorf("stale engine: %s", out)
		}
	}
	const join = "CREATE TABLE t (k UInt64) ENGINE=Join(ANY, LEFT, k)"
	if got := parseWith(t, join, "clickhouse").SQL(); got != join {
		t.Error(got)
	}
	rejectFaithful(t, sql, "mysql", "mariadb", "postgresql", "sqlserver", "sqlite", "generic")
	rejectFaithful(t, "CREATE TABLE t (x UInt8) ENGINE = S3(x,)", "clickhouse")
}

func TestFaithfulParallelWith(t *testing.T) {
	const first = "CREATE TABLE a (x UInt8) ENGINE = Memory"
	const sql = first + " PARALLEL WITH CREATE TABLE b (x UInt8) ENGINE = Memory PARALLEL WITH CREATE TABLE c (x UInt8) ENGINE = Memory"
	tree := parseWith(t, sql+"; SELECT 1", "clickhouse")
	if len(tree.Statements) != 2 {
		t.Fatalf("statements: %d", len(tree.Statements))
	}
	s := tree.Statements[0].(*ast.ParallelWithStatement)
	if len(s.Children()) != 3 || s.Statements[2].(*ast.CreateTableStatement).Name != "c" || strings.Count(s.SQL(), "PARALLEL WITH") != 2 {
		t.Error(s.SQL())
	}
	rejectFaithful(t, sql, "mysql", "mariadb", "postgresql", "sqlite", "sqlserver", "generic", "oracle")
	rejectFaithful(t, first+" PARALLEL WITH SELECT 1", "clickhouse")
	rejectFaithful(t, first+" PARALLEL WITH", "clickhouse")
	rejectFaithful(t, first+" PARALLEL WITH ; CREATE TABLE b (x UInt8)", "clickhouse")
}

func TestFaithfulCharsets(t *testing.T) {
	const sql = "SELECT CONVERT(x USING `my charset`), CAST(x AS CHAR(10) CHARACTER SET `my charset`), CAST(y AS CHAR CHARSET `A``B`)"
	for _, d := range []keywords.SQLDialect{"mysql", "mariadb"} {
		tree := parseWith(t, sql, d)
		columns := tree.Statements[0].(*ast.SelectStatement).Columns
		k := columns[0].(*ast.FunctionCall).Arguments[1].(*ast.KeywordArgument)
		c := columns[1].(*ast.CastExpression)
		if k.Value.(*ast.Identifier).Name != "my charset" || c.Type != "CHAR(10)" || c.Charset.Name != "my charset" || len(c.Children()) != 2 {
			t.Error(tree.SQL())
		}
		for _, out := range formatterOutputs(tree) {
			if !strings.EqualFold(strings.TrimSuffix(strings.Join(strings.Fields(out), " "), ";"), sql) || !strings.Contains(out, "`A``B`") {
				t.Errorf("%s: %s", d, out)
			}
		}
	}
	for _, q := range []string{"SELECT CONVERT(x USING utf8mb4)", "SELECT CAST(x AS CHAR CHARACTER SET utf8mb4)", "SELECT CAST(x AS CHAR CHARSET `my charset`)"} {
		rejectFaithful(t, q, "postgresql", "sqlite", "clickhouse", "sqlserver", "bigquery")
	}
}

func TestFaithfulSRID(t *testing.T) {
	for _, v := range []string{"0x10E6", "0b110", "4326"} {
		sql := "CREATE TABLE t (p POINT SRID " + v + ")"
		tree := parseWith(t, sql, "mysql")
		if tree.SQL() != sql {
			t.Error(tree.SQL())
		}
		rejectFaithful(t, sql, "postgresql", "sqlite", "sqlserver", "mariadb", "clickhouse")
	}
	for _, v := range []string{"0x", "0b2", "0xF;DROP", "2e3", "1.2"} {
		if ast.ValidSRIDLiteral(v) {
			t.Errorf("accepted invalid SRID %q", v)
		}
	}
}

func TestFaithfulStarNames(t *testing.T) {
	const sql = "SELECT * APPLY (sum) EXCEPT (x, `a.b`, `字段`) FROM t"
	tree := parseWith(t, sql, "clickhouse")
	for _, out := range formatterOutputs(tree) {
		if !strings.EqualFold(strings.TrimSuffix(strings.Join(strings.Fields(out), " "), ";"), sql) {
			t.Errorf("%s -> %s", sql, out)
		}
	}
}
