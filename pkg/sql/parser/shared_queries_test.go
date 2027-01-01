// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func sharedSelect(t *testing.T, d keywords.SQLDialect, q string) *ast.SelectStatement {
	t.Helper()
	tree, err := ParseWithDialect(q, d)
	if err != nil {
		t.Fatal(q, err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	again, err := ParseWithDialect(tree.SQL(), d)
	if err != nil {
		t.Fatal(tree.SQL(), err)
	}
	defer ast.ReleaseAST(again)
	if tree.SQL() != again.SQL() {
		t.Fatalf("unstable %q -> %q", tree.SQL(), again.SQL())
	}
	return tree.Statements[0].(*ast.SelectStatement)
}

func TestSharedQueryJoins(t *testing.T) {
	s := sharedSelect(t, "postgresql", "SELECT * FROM (a JOIN b USING (id)) AS j(k)")
	ref := s.From[0]
	g := ast.TableRefJoinGroup(&ref)
	if g == nil || ref.Alias != "j" || !ref.AliasAS || ref.ColumnAliases.Names[0] != "k" || len(g.Children()) != 2 || g.Tables[0].Alias != "" || len(s.Joins) != 0 {
		t.Fatalf("alias scope: %+v", ref)
	}
	s = sharedSelect(t, "postgresql", "SELECT * FROM a LEFT JOIN b JOIN c ON b.id=c.id USING (x)")
	g = ast.TableRefJoinGroup(&s.Joins[0].Right)
	if len(s.Joins) != 1 || len(s.Joins[0].Using) != 1 || g == nil || g.Joins[0].Condition == nil {
		t.Fatal("wrong ON association")
	}
	s = sharedSelect(t, "sqlserver", "SELECT {fn NOW()} FROM {oj a LEFT OUTER JOIN b ON a.id=b.id}")
	if !ast.TableRefJoinGroup(&s.From[0]).ODBC || s.Columns[0].(*ast.ODBCEscape).Kind != "fn" {
		t.Fatal("missing ODBC escapes")
	}
}

func TestSharedQueryRejections(t *testing.T) {
	for _, tc := range []struct {
		d keywords.SQLDialect
		q string
	}{
		{"oracle", "SELECT * FROM t PIVOT (SUM(a) FOR (b,c) IN ((1)))"},
		{"sqlserver", "SELECT * FROM t PIVOT (SUM(a) FOR t.b IN (x))"},
		{"snowflake", "SELECT * FROM t PIVOT (SUM(a) FOR (b,c) IN ((1,2)))"},
		{"sqlite", "SELECT EXISTS((SELECT 1))"},
		{"sqlserver", "SELECT ARRAY((SELECT 1))"},
		{"mysql", "SELECT a[1].f FROM t"},
		{"postgresql", "SELECT x IS NULL::BOOLEAN FROM t"},
		{"bigquery", "SELECT * FROM 144A"},
		{"postgresql", "SELECT * FROM db.01_t"},
		{"clickhouse", "SELECT 1.23abc"},
		{"postgresql", "SELECT offset FROM t"},
		{"postgresql", "SELECT and(1,2)"},
		{"mysql", "SELECT LIKE(a, 'x%') FROM t"},
		{"oracle", "SELECT TOP 3 a FROM t"},
		{"bigquery", "SELECT ARRAY(1,2)"},
		{"sqlite", "SELECT * FROM a, (b,c)"},
		{"mysql", "SELECT * FROM (a JOIN b USING (id)) j"},
		{"sqlserver", "SELECT * FROM (a JOIN b ON a.i=b.i) AS j"},
		{"postgresql", "SELECT {fn NOW()}"},
		{"postgresql", "SELECT * FROM {oj a LEFT JOIN b ON a.id=b.id}"},
		{"postgresql", "SELECT * FROM a JOIN b JOIN c ON b.id=c.id"},
		{"sqlite", "SELECT * FROM a JOIN b JOIN c ON b.id=c.id ON a.id=b.id"},
	} {
		if tree, err := ParseWithDialect(tc.q, tc.d); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s accepted %s", tc.d, tc.q)
		}
	}
}

func TestSharedQueryPivot(t *testing.T) {
	s := sharedSelect(t, "oracle", "SELECT * FROM t JOIN u ON t.id=u.id PIVOT (SUM(a) FOR (b,c) IN (('x', 1) AS x1))")
	ref := &s.From[0]
	if ast.TableRefJoinGroup(ref).Joins[0].Condition == nil || len(ref.Pivot.Children()) != 3 {
		t.Fatal("missing joined input or pivot children")
	}
	col := ref.Pivot.Columns[0]
	if len(col.Column.(*ast.TupleExpression).Expressions) != 2 || col.InValues[0].(*ast.AliasedExpression).Alias != "x1" {
		t.Fatal("missing pivot tuple")
	}
	s = sharedSelect(t, "bigquery", "SELECT * FROM p PIVOT (SUM(a) FOR p.b IN ('x'))")
	if s.From[0].Pivot.Columns[0].Column.(*ast.Identifier).Table != "p" {
		t.Fatal("missing qualifier")
	}
}

func TestSharedQueryExpressions(t *testing.T) {
	s := sharedSelect(t, "postgresql", "SELECT s.a[0].b FROM t")
	f := s.Columns[0].(*ast.FieldAccessExpression)
	if _, ok := f.Expr.(*ast.ArraySubscriptExpression); !ok || f.Field != "b" {
		t.Fatal("missing array base")
	}
	s = sharedSelect(t, "snowflake", "SELECT $1.elem, x:from.a[1].b FROM @s t")
	if s.Columns[0].(*ast.FieldAccessExpression).Field != "elem" || len(s.Columns[1].(*ast.VariantPath).Segments) != 4 {
		t.Fatal("path segments lost")
	}
	s = sharedSelect(t, "bigquery", "SELECT ARRAY((SELECT 1 UNION ALL SELECT 2))")
	if !s.Columns[0].(*ast.ArrayConstructorExpression).Query.(*ast.SetOperation).All {
		t.Fatal("missing UNION ALL")
	}
	s = sharedSelect(t, "mysql", "SELECT EXISTS((SELECT 1))")
	if s.Columns[0].(*ast.ExistsExpression).Subquery == nil {
		t.Fatal("missing EXISTS query")
	}
	s = sharedSelect(t, "duckdb", "SELECT x IS NULL::BOOLEAN FROM t")
	if s.Columns[0].(*ast.CastExpression).Expr.(*ast.BinaryExpression).Operator != "IS NULL" {
		t.Fatal("cast does not cover IS NULL")
	}
}

func TestSharedQueryDigitNames(t *testing.T) {
	s := sharedSelect(t, "clickhouse", "SELECT 1x, 1_000, 0xFF, 1e3 FROM db.01_t")
	if s.Columns[0].(*ast.Identifier).Name != "1x" || s.From[0].Name != "db.01_t" {
		t.Fatal("digit-leading names lost")
	}
	for _, e := range s.Columns[1:] {
		if _, ok := e.(*ast.LiteralValue); !ok {
			t.Fatalf("numeric changed to %T", e)
		}
	}
	s = sharedSelect(t, "bigquery", "SELECT foo.bar.25x FROM p.d.144A")
	id := s.Columns[0].(*ast.Identifier)
	if id.Table != "foo.bar" || id.Name != "25x" || s.From[0].Name != "p.d.144A" {
		t.Fatal("incorrect path")
	}
}

func TestSharedQueryWords(t *testing.T) {
	s := sharedSelect(t, "clickhouse", "SELECT all, offset, values, interval, key, ties FROM t")
	for _, e := range s.Columns {
		if _, ok := e.(*ast.Identifier); !ok {
			t.Fatalf("want column, got %T", e)
		}
	}
	s = sharedSelect(t, "clickhouse", "SELECT and(a,b), or(a,b), xor(a,b), array(1), left(s,2), right(s,2) FROM t")
	for _, e := range s.Columns {
		if _, ok := e.(*ast.FunctionCall); !ok {
			t.Fatalf("want call, got %T", e)
		}
	}
	// ClickHouse reads not(a) = b as NOT (a = b), also without a space.
	s = sharedSelect(t, "clickhouse", "SELECT not(a) = b FROM t")
	if u, ok := s.Columns[0].(*ast.UnaryExpression); !ok || u.Operator != ast.Not {
		t.Fatalf("want NOT over the comparison, got %T", s.Columns[0])
	}
	s = sharedSelect(t, "bigquery", "SELECT offset FROM UNNEST([1]) AS x WITH OFFSET AS offset ORDER BY offset")
	if !s.From[0].AliasAS || s.From[0].Modifiers.WithOffset.Alias != "offset" || s.Columns[0].(*ast.Identifier).Name != "offset" {
		t.Fatal("missing OFFSET alias")
	}
	s = sharedSelect(t, "redshift", "SELECT ARRAY(1, 2), ARRAY[1, 2]")
	if len(s.Columns[0].(*ast.FunctionCall).Arguments) != 2 || len(s.Columns[1].(*ast.ArrayConstructorExpression).Elements) != 2 {
		t.Fatal("array call and constructor confused")
	}
}

func TestSharedQueryKeywords(t *testing.T) {
	s := sharedSelect(t, "clickhouse", "SELECT ALL x, INTERVAL 1 DAY FROM a LEFT JOIN b ON a.id=b.id WHERE x AND NOT y LIMIT 2 OFFSET 1")
	if len(s.Columns) != 2 || s.Joins[0].Type != "LEFT" || s.Offset == nil || s.Where.(*ast.BinaryExpression).Operator != "AND" {
		t.Fatal("lost keyword")
	}
	if _, ok := s.Columns[1].(*ast.IntervalExpression); !ok {
		t.Fatal("lost interval")
	}
	s = sharedSelect(t, "snowflake", "SELECT a LIKE b, a ILIKE b FROM t")
	if s.Columns[0].(*ast.BinaryExpression).Operator != "LIKE" || s.Columns[1].(*ast.BinaryExpression).Operator != "ILIKE" {
		t.Fatal("lost LIKE operator")
	}
}

func TestSharedQueryJoinVariants(t *testing.T) {
	s := sharedSelect(t, "postgresql", "SELECT * FROM z, (a JOIN b USING (id)) j")
	if len(s.From) != 2 || s.From[1].Alias != "j" || ast.TableRefJoinGroup(&s.From[1]) == nil {
		t.Fatal("lost second table")
	}
	s = sharedSelect(t, "sqlserver", "SELECT * FROM {oj a LEFT OUTER JOIN {oj b RIGHT OUTER JOIN c ON b.id=c.id} ON a.id=b.id}")
	g := ast.TableRefJoinGroup(&s.From[0])
	if !ast.TableRefJoinGroup(&g.Joins[0].Right).ODBC {
		t.Fatal("lost nested ODBC join")
	}
}
