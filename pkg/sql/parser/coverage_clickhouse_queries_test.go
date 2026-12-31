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

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func clickHouseQueryTree(t *testing.T, sql string) ast.Statement {
	t.Helper()
	tree := parseClickHouseSelect(t, sql)
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	return tree.Statements[0]
}

func TestClickHouseQuerySettingsAndInsertTargets(t *testing.T) {
	derived := clickHouseQueryTree(t, "SELECT * FROM (SELECT 1 SETTINGS max_threads = 1)").(*ast.SelectStatement)
	insert := clickHouseQueryTree(t, "INSERT INTO t SELECT 1 SETTINGS max_threads = 1").(*ast.InsertStatement)
	for _, q := range []*ast.SelectStatement{derived.From[0].Subquery, insert.Query.(*ast.SelectStatement)} {
		if len(q.Settings) != 1 || q.Settings[0].Name != "max_threads" || q.Settings[0].Value.(*ast.LiteralValue).SQL() != "1" {
			t.Fatalf("unexpected SETTINGS: %+v", q.Settings)
		}
	}
	mapping := clickHouseQueryTree(t, "SELECT 1 SETTINGS additional_table_filters = {'t': 'a = 1'}").(*ast.SelectStatement)
	value, ok := mapping.Settings[0].Value.(*ast.ObjectLiteral)
	if !ok || len(value.Entries) != 1 || value.Entries[0].Key.(*ast.LiteralValue).SQL() != "'t'" || value.Entries[0].Value.(*ast.LiteralValue).SQL() != "'a = 1'" {
		t.Fatalf("unexpected SETTINGS map: %#v", mapping.Settings[0].Value)
	}
	withColumns := clickHouseQueryTree(t, "INSERT INTO t (c0.c1, n.a) VALUES (1, 2)").(*ast.InsertStatement)
	column := withColumns.Columns[0].(*ast.Identifier)
	if column.Table != "c0" || column.Name != "c1" {
		t.Fatalf("unexpected dotted INSERT column: %#v", column)
	}
	intoFunction := clickHouseQueryTree(t, "INSERT INTO FUNCTION file('a.csv') PARTITION BY x SELECT 1 AS x").(*ast.InsertStatement)
	target := intoFunction.DialectExtras()
	if target.TableFunction.Name != "file" || target.FunctionPartitionBy.(*ast.Identifier).Name != "x" {
		t.Fatalf("unexpected INSERT target: %#v", target)
	}
}

func rejectClickHouseQueryIn(t *testing.T, sql string, dialects ...keywords.SQLDialect) {
	t.Helper()
	for _, d := range dialects {
		tree, err := gosqlx.ParseWithDialect(sql, d)
		if err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s accepted %q", d, sql)
		}
	}
}

func TestClickHouseQuerySettingsAndInsertTargetDialectGates(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM (SELECT 1 SETTINGS max_threads = 1)",
		"INSERT INTO t SELECT 1 SETTINGS max_threads = 1",
		"SELECT 1 SETTINGS additional_table_filters = {'t': 'a = 1'}",
		"INSERT INTO FUNCTION file('a.csv') PARTITION BY x SELECT 1 AS x",
	} {
		rejectClickHouseQueryIn(t, sql, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectDuckDB, keywords.DialectGeneric)
	}
	// PostgreSQL also accepts a dotted INSERT column as a composite field.
	rejectClickHouseQueryIn(t, "INSERT INTO t (c0.c1, n.a) VALUES (1, 2)",
		keywords.DialectMySQL, keywords.DialectSQLite, keywords.DialectGeneric)
}

func TestClickHouseQueryExpressionForms(t *testing.T) {
	tree := clickHouseQueryTree(t, "SELECT (1 AS x) + x, [1 AS a, a + 1], (), ((1,), 2), 0x1.8p1, 0b101, 1_000.").(*ast.SelectStatement)
	left := tree.Columns[0].(*ast.BinaryExpression).Left.(*ast.ParenthesizedExpression)
	alias := left.Expr.(*ast.AliasedExpression)
	if !alias.Nested || alias.Alias != "x" || alias.Expr.(*ast.LiteralValue).SQL() != "1" {
		t.Fatalf("unexpected parenthesized alias: %#v", alias)
	}
	array := tree.Columns[1].(*ast.ArrayConstructorExpression)
	if len(array.Elements) != 2 || array.Elements[0].(*ast.AliasedExpression).Alias != "a" {
		t.Fatalf("unexpected array elements: %#v", array.Elements)
	}
	if empty := tree.Columns[2].(*ast.TupleExpression); len(empty.Expressions) != 0 || empty.Single {
		t.Fatalf("unexpected empty tuple: %#v", empty)
	}
	pair := tree.Columns[3].(*ast.TupleExpression)
	elem := pair.Expressions[0].(*ast.TupleExpression)
	if !elem.Single || len(elem.Expressions) != 1 || elem.Expressions[0].(*ast.LiteralValue).SQL() != "1" {
		t.Fatalf("unexpected one-element tuple: %#v", elem)
	}
	for i, want := range []struct{ spelling, typ string }{{"0x1.8p1", "float"}, {"0b101", "int"}, {"1_000.", "float"}} {
		lit := tree.Columns[i+4].(*ast.LiteralValue)
		if lit.SQL() != want.spelling || lit.Type != want.typ {
			t.Errorf("unexpected numeric literal: %#v", lit)
		}
	}
}

func TestClickHouseQueryExpressionDialectGates(t *testing.T) {
	for _, sql := range []string{
		"SELECT (1 AS x) + x",
		"SELECT [1 AS a, a + 1]",
		"SELECT count() FROM t WHERE (a AS b) IN (1, 2)",
		"SELECT x LIKE ('a' AS y) FROM t",
		"SELECT ()",
		"SELECT 0x1.8p1",
	} {
		rejectClickHouseQueryIn(t, sql, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSnowflake, keywords.DialectGeneric)
	}
	rejectClickHouseQueryIn(t, "SELECT ((1,), 2)", keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectGeneric)
	for _, sql := range []string{"SELECT 0x1p", "SELECT 0x.p1", "SELECT 0x.8p-", "SELECT (1 AS)"} {
		rejectClickHouseQueryIn(t, sql, keywords.DialectClickHouse)
	}
}

func TestClickHouseQueryExplainAndTableFunctionSettings(t *testing.T) {
	query := clickHouseQueryTree(t, "SELECT explain FROM (EXPLAIN PLAN actions = 1, header = 1 SELECT 1)").(*ast.SelectStatement)
	explain := query.From[0].Modifiers.Dialect.Query.(*ast.ExplainStatement)
	if !explain.InSubquery || explain.Mode != ast.ExplainPlan || len(explain.Settings) != 2 ||
		explain.Settings[0].Name != "actions" || len(explain.Children()) != 3 {
		t.Fatalf("unexpected EXPLAIN: %#v", explain)
	}
	if sel, ok := explain.Statement.(*ast.SelectStatement); !ok || len(sel.Columns) != 1 {
		t.Fatalf("unexpected explained query: %#v", explain.Statement)
	}
	query = clickHouseQueryTree(t, "SELECT * FROM mysql('h', 'd', 't', 'u', 'p', SETTINGS connect_timeout = 1)").(*ast.SelectStatement)
	args := query.From[0].TableFunc.Arguments
	settings, ok := args[len(args)-1].(*ast.FunctionSettingsArgument)
	if !ok || len(settings.Settings) != 1 || settings.Settings[0].Name != "connect_timeout" || len(settings.Children()) != 1 {
		t.Fatalf("unexpected table function arguments: %#v", args)
	}
}

func TestClickHouseQueryExplainAndTableFunctionDialectGates(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM (EXPLAIN SELECT 1)",
		"SELECT explain FROM (EXPLAIN actions = 1 SELECT 1)",
		"SELECT * FROM mysql('h', 'd', 't', 'u', 'p', SETTINGS connect_timeout = 1)",
	} {
		rejectClickHouseQueryIn(t, sql, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLite, keywords.DialectGeneric)
	}
}

func TestClickHouseQueryJSONPaths(t *testing.T) {
	query := clickHouseQueryTree(t, "SELECT json.a.b[].c, json.^a, json.@a FROM t").(*ast.SelectStatement)
	field := query.Columns[0].(*ast.FieldAccessExpression)
	step := field.Expr.(*ast.JSONArrayPathExpression)
	name := step.Expr.(*ast.Identifier)
	if field.Field != "c" || name.Table != "json.a" || name.Name != "b" || len(step.Children()) != 1 {
		t.Fatalf("unexpected JSON [] path: %s", field.SQL())
	}
	subobject, at := query.Columns[1].(*ast.FieldAccessExpression), query.Columns[2].(*ast.FieldAccessExpression)
	if !subobject.Subobject || !at.AtPath || at.Field != "a" || at.TokenLiteral() != ".@" {
		t.Fatalf("unexpected JSON field steps: %#v, %#v", subobject, at)
	}
	for _, sql := range []string{"SELECT json.a.b[].c FROM t", "SELECT json.@a FROM t"} {
		rejectClickHouseQueryIn(t, sql, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLite, keywords.DialectGeneric)
	}
}

func TestClickHouseQueryArrayJoinsFillAndTotals(t *testing.T) {
	tree := clickHouseQueryTree(t, "SELECT * FROM t ARRAY JOIN a AS b INNER JOIN u ON b = u.b LEFT ARRAY JOIN c").(*ast.SelectStatement)
	joins := tree.DialectExtras().ArrayJoins
	if len(tree.Joins) != 1 || len(joins) != 2 || joins[0].After != 0 || joins[1].After != 1 || !joins[1].Clause.Left {
		t.Fatalf("unexpected normal and array joins: %#v, %#v", tree.Joins, joins)
	}
	if elem := joins[0].Clause.Elements[0]; elem.Alias != "b" || elem.Expr.(*ast.Identifier).Name != "a" {
		t.Fatalf("unexpected array join element: %#v", elem)
	}
	fill := clickHouseQueryTree(t, "SELECT a FROM t ORDER BY a WITH FILL FROM 1 TO 10 STEP 2 STALENESS 3").(*ast.SelectStatement).OrderBy[0].WithFill
	if len(fill.Children()) != 4 || fill.Staleness.(*ast.LiteralValue).SQL() != "3" {
		t.Fatalf("unexpected fill bounds: %#v", fill)
	}
	totals := clickHouseQueryTree(t, "SELECT count() FROM t WITH TOTALS").(*ast.SelectStatement)
	if len(totals.GroupBy) != 0 || !totals.DialectExtras().GroupByModifiers.WithTotals {
		t.Fatalf("unexpected grouping for standalone WITH TOTALS: %#v", totals.DialectExtras())
	}
}

func TestClickHouseQueryArrayJoinsFillAndTotalsDialectGates(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM t ARRAY JOIN a AS b INNER JOIN u ON b = u.b",
		"SELECT * FROM t ARRAY JOIN a ARRAY JOIN b",
		"SELECT a FROM t ORDER BY a WITH FILL FROM 1 TO 10 STEP 2 STALENESS 3",
		"SELECT count() FROM t WITH TOTALS",
	} {
		rejectClickHouseQueryIn(t, sql, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectDuckDB, keywords.DialectGeneric)
	}
}

func TestClickHouseQueryPipes(t *testing.T) {
	q := clickHouseQueryTree(t, "FROM t |> WHERE a = 1 |> LEFT ARRAY JOIN b AS c |> OFFSET 1 SETTINGS max_threads = 1").(*ast.PipeQuery)
	if len(q.From) != 1 || q.From[0].Name != "t" || len(q.Operators) != 3 {
		t.Fatalf("unexpected pipe source or operators: %#v", q)
	}
	if op := q.Operators[0]; op.Kind != ast.PipeWhere || op.Condition.(*ast.BinaryExpression).Right.(*ast.LiteralValue).SQL() != "1" {
		t.Fatalf("unexpected WHERE step: %#v", op)
	}
	if op := q.Operators[1]; op.Kind != ast.PipeArrayJoin || !op.ArrayJoin.Left || op.ArrayJoin.Elements[0].Alias != "c" {
		t.Fatalf("unexpected ARRAY JOIN step: %#v", op)
	}
	if op := q.Operators[2]; op.Kind != ast.PipeOffset || op.Offset.(*ast.LiteralValue).SQL() != "1" {
		t.Fatalf("unexpected OFFSET step: %#v", op)
	}
	if len(q.Settings) != 1 || q.Settings[0].Name != "max_threads" {
		t.Fatalf("unexpected pipe settings: %#v", q.Settings)
	}
	rejectClickHouseQueryIn(t, "FROM t |> WHERE a = 1", keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectDuckDB, keywords.DialectGeneric)
	rejectClickHouseQueryIn(t, "FROM t |> LEFT ARRAY JOIN a", keywords.DialectBigQuery)
	rejectClickHouseQueryIn(t, "FROM t |> CALL f()", keywords.DialectClickHouse)
}

func TestClickHouseQueryExpressionVariants(t *testing.T) {
	query := clickHouseQueryTree(t, "SELECT (1, 2,) FROM t PREWHERE a AS p WHERE p AS w GROUP BY a AS g HAVING g AS h ORDER BY a AS o").(*ast.SelectStatement)
	tuple := query.Columns[0].(*ast.TupleExpression)
	if !tuple.TrailingComma || tuple.Single || len(tuple.Expressions) != 2 {
		t.Fatalf("unexpected tuple: %#v", tuple)
	}
	for i, expr := range []ast.Expression{query.PrewhereClause, query.Where, query.GroupBy[0], query.Having, query.OrderBy[0].Expression} {
		a, ok := expr.(*ast.AliasedExpression)
		if !ok || !a.Nested || a.Alias != []string{"p", "w", "g", "h", "o"}[i] {
			t.Errorf("unexpected expression alias: %#v", expr)
		}
	}
	scalar := clickHouseQueryTree(t, "SELECT (EXPLAIN SELECT 1)").(*ast.SelectStatement).Columns[0].(*ast.SubqueryExpression)
	if explain, ok := scalar.Subquery.(*ast.ExplainStatement); !ok || !explain.InSubquery {
		t.Fatalf("unexpected scalar subquery: %#v", scalar.Subquery)
	}
	rejectClickHouseQueryIn(t, "SELECT 1 WHERE EXISTS (EXPLAIN SELECT 1)", keywords.DialectClickHouse)
	rejectClickHouseQueryIn(t, "SELECT a FROM t WHERE a AS b", keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectGeneric)
}

func TestClickHouseQuerySettingsPlacementVariants(t *testing.T) {
	outer := clickHouseQueryTree(t, "SELECT * FROM (SELECT 1 SETTINGS max_threads = 1 UNION ALL SELECT 2 SETTINGS max_threads = 2)").(*ast.SelectStatement)
	set := outer.From[0].SetSubquery
	for i, operand := range []ast.Statement{set.Left, set.Right} {
		s := operand.(*ast.SelectStatement)
		if len(s.Settings) != 1 || !s.DialectExtras().LocalSettings || s.Settings[0].Value.(*ast.LiteralValue).SQL() != []string{"1", "2"}[i] {
			t.Fatalf("unexpected settings for operand %d: %#v", i, s.Settings)
		}
	}
	insert := clickHouseQueryTree(t, "INSERT INTO t (SELECT 1) SETTINGS max_threads = 1").(*ast.InsertStatement)
	if len(insert.DialectExtras().TrailingSettings) != 1 || insert.DialectExtras().TrailingSettingsParens != 1 || len(insert.Query.(*ast.SelectStatement).Settings) != 0 {
		t.Fatalf("unexpected INSERT settings: %#v", insert.DialectExtras())
	}
	for _, sql := range []string{
		"SELECT * FROM ((SELECT 1) SETTINGS max_threads = 1)",
		"SELECT * FROM (SELECT 1 SETTINGS max_threads = 1 FORMAT Null)",
		"SELECT mysql('h', 'd', 't', 'u', 'p', SETTINGS connect_timeout = 1)",
	} {
		rejectClickHouseQueryIn(t, sql, keywords.DialectClickHouse)
	}
}
