// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func bindingStatement(t *testing.T, d keywords.SQLDialect, sql string) ast.Statement {
	t.Helper()
	tree, err := parseIn(d, sql)
	if err != nil {
		t.Fatal(sql, err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	return tree.Statements[0]
}

func bindingSelect(t *testing.T, d keywords.SQLDialect, sql string) *ast.SelectStatement {
	t.Helper()
	return bindingStatement(t, d, sql).(*ast.SelectStatement)
}

func bindingBinary(t *testing.T, e ast.Expression, op string) *ast.BinaryExpression {
	t.Helper()
	b, ok := e.(*ast.BinaryExpression)
	if !ok || b.Operator != op {
		t.Fatalf("want %s at root of %T", op, e)
	}
	return b
}

func TestOperatorBindingSelectEquals(t *testing.T) {
	for _, prefix := range []string{"SELECT ", "SELECT DISTINCT ", "SELECT TOP 2 "} {
		s := bindingSelect(t, "sqlserver", prefix+"n = a FROM t")
		a := s.Columns[0].(*ast.AliasedExpression)
		if !a.AliasEquals || a.Alias != "n" || a.Expr.(*ast.Identifier).Name != "a" || !strings.Contains(s.SQL(), "n = a") {
			t.Fatal(s.SQL())
		}
		s = bindingSelect(t, "sqlserver", prefix+"@p = a FROM t")
		v := s.Columns[0].(*ast.AssignmentExpression)
		if !v.SelectEquals || v.Target.(*ast.LiteralValue).Value != "@p" || v.Value.(*ast.Identifier).Name != "a" || !strings.Contains(s.SQL(), "@p = a") {
			t.Fatal(s.SQL())
		}
	}
	s := bindingSelect(t, "sqlserver", "SELECT (n = a), CASE WHEN n = a THEN 1 END FROM t WHERE n = a")
	bindingBinary(t, s.Columns[0].(*ast.ParenthesizedExpression).Expr, "=")
	bindingBinary(t, s.Columns[1].(*ast.CaseExpression).WhenClauses[0].Condition, "=")
	bindingBinary(t, s.Where, "=")
	for _, d := range []keywords.SQLDialect{"postgresql", "sqlite", "mysql", "oracle"} {
		bindingBinary(t, bindingSelect(t, d, "SELECT n = a FROM t").Columns[0], "=")
	}
	bindingBinary(t, bindingSelect(t, "mysql", "SELECT @p = a FROM t").Columns[0], "=")
}

func TestOperatorBindingArithmetic(t *testing.T) {
	for _, tc := range []struct {
		d               keywords.SQLDialect
		sql, op, nested string
		right           bool
	}{
		{"sqlite", "1+2||3", "+", "||", true},
		{"sqlite", "1*2->>3", "*", "->>", true},
		{"sqlite", "1/2||3", "/", "||", true},
		{"sqlite", "1-2->3", "-", "->", true},
		{"sqlite", "1||2->3", "->", "||", false},
		{"sqlite", "1->2||3", "||", "->", false},
		{"sqlite", "1|2&4", "&", "|", false},
		{"sqlite", "5 & 3 << 1", "<<", "&", false},
		{"sqlite", "1|2>>3", ">>", "|", false},
		{"oracle", "1||2-3", "-", "||", false},
		{"oracle", "1||2+3", "+", "||", false},
		{"oracle", "1||2*3", "||", "*", true},
		{"postgresql", "1||2-3", "||", "-", true},
		{"mysql", "1|2&4", "|", "&", true},
	} {
		t.Run(string(tc.d)+tc.sql, func(t *testing.T) {
			b := bindingBinary(t, bindingSelect(t, tc.d, "SELECT "+tc.sql).Columns[0], tc.op)
			child := b.Left
			if tc.right {
				child = b.Right
			}
			bindingBinary(t, child, tc.nested)
		})
	}
	s := bindingSelect(t, "sqlite", "SELECT 'a' -> 'b' COLLATE NOCASE")
	c := bindingBinary(t, s.Columns[0], "->").Right.(*ast.CollateExpression)
	if c.Collation != "NOCASE" || c.Expr.(*ast.LiteralValue).Value != "b" {
		t.Fatal(s.SQL())
	}
}

func bindingReject(t *testing.T, d keywords.SQLDialect, sql string) {
	t.Helper()
	if tree, err := parseIn(d, sql); err == nil {
		defer ast.ReleaseAST(tree)
		t.Errorf("%s accepted %s", d, sql)
	}
}

func TestOperatorBindingOracle(t *testing.T) {
	for _, tc := range []struct{ tail, kind string }{{"NOT NULL", "NOT NULL"}, {"DEFAULT 0", "DEFAULT"}, {"INVISIBLE", "INVISIBLE"}} {
		sql := "ALTER TABLE t MODIFY c " + tc.tail
		op := bindingStatement(t, "oracle", sql).(*ast.AlterStatement).Operation.(*ast.AlterTableOperation)
		def := op.ColumnDef
		if def.Type != "" || len(def.Constraints) != 1 || def.Constraints[0].Type != tc.kind {
			t.Fatalf("%s: %+v", sql, def)
		}
		for _, d := range []keywords.SQLDialect{"postgresql", "mysql", "mariadb"} {
			bindingReject(t, d, sql)
		}
	}
	for _, word := range []string{"OLD", "NEW"} {
		sql := "UPDATE t SET c = 2 RETURNING " + word + " c INTO :v"
		u := bindingStatement(t, "oracle", sql).(*ast.UpdateStatement)
		k := u.Returning[0].(*ast.KeywordArgument)
		if k.Keyword != word || k.Value.(*ast.Identifier).Name != "c" || len(u.Extras.ReturningInto) != 1 || u.SQL() != sql {
			t.Fatal(u.SQL())
		}
		pg := bindingStatement(t, "postgresql", "UPDATE t SET c = 2 RETURNING "+word+" c").(*ast.UpdateStatement)
		if a, ok := pg.Returning[0].(*ast.AliasedExpression); !ok || a.Alias != "c" {
			t.Fatal(pg.SQL())
		}
	}
	const sql = "SELECT * FROM t SUBPARTITION (p)"
	ref := bindingSelect(t, "oracle", sql).From[0]
	if ref.Alias != "" || ref.Modifiers == nil || ref.Modifiers.Dialect == nil || !ref.Modifiers.Dialect.Subpartition || ref.Modifiers.Partitions[0] != "p" {
		t.Fatalf("%+v", ref)
	}
	// SUBPARTITION is a valid alias with a column alias list in PostgreSQL.
	if ref := bindingSelect(t, "postgresql", sql).From[0]; ref.Alias != "SUBPARTITION" {
		t.Fatalf("%+v", ref)
	}
	bindingReject(t, "oracle", "SELECT * FROM t SUBPARTITION (p,q)")
}

func TestOperatorBindingPostfix(t *testing.T) {
	const sql = `SELECT ts AT TIME ZONE tz COLLATE "C" FROM t`
	s := bindingSelect(t, "postgresql", sql)
	z := s.Columns[0].(*ast.AtTimeZoneExpression)
	c := z.Zone.(*ast.CollateExpression)
	if !c.Quoted || c.Collation != "C" || c.Expr.(*ast.Identifier).Name != "tz" {
		t.Fatal(s.SQL())
	}
	other := bindingSelect(t, "oracle", sql).Columns[0].(*ast.CollateExpression)
	if _, ok := other.Expr.(*ast.AtTimeZoneExpression); !ok {
		t.Fatal(other.SQL())
	}
	const variant = "SELECT -v:k::NUMBER FROM t"
	u := bindingSelect(t, "snowflake", variant).Columns[0].(*ast.UnaryExpression)
	cast := u.Expr.(*ast.CastExpression)
	path := cast.Expr.(*ast.VariantPath)
	if u.Operator != ast.Minus || cast.Type != "NUMBER" || path.Root.(*ast.Identifier).Name != "v" || path.Segments[0].Name != "k" {
		t.Fatal(u.SQL())
	}
	bindingReject(t, "postgresql", variant)
}

func TestOperatorBindingTuple(t *testing.T) {
	for _, sql := range []string{"SELECT p.1.2 FROM t", "SELECT t.p.1.2 FROM t", "SELECT (p).1.2 FROM t", "SELECT tuple(1, 2).1.2 FROM t"} {
		s := bindingSelect(t, "clickhouse", sql)
		outer := s.Columns[0].(*ast.FieldAccessExpression)
		inner := outer.Expr.(*ast.FieldAccessExpression)
		if inner.Field != "1" || outer.Field != "2" || inner.Pos.Column+2 != outer.Pos.Column || s.SQL() != sql {
			t.Fatalf("%s: %s", sql, s.SQL())
		}
	}
	s := bindingSelect(t, "clickhouse", "SELECT a[1].1 FROM t")
	f := s.Columns[0].(*ast.FieldAccessExpression)
	if _, ok := f.Expr.(*ast.ArraySubscriptExpression); !ok || f.Field != "1" || s.SQL() != "SELECT a[1].1 FROM t" {
		t.Fatal(s.SQL())
	}
	for _, d := range []keywords.SQLDialect{"postgresql", "mysql", "snowflake"} {
		bindingReject(t, d, "SELECT p.1.2 FROM t")
		bindingReject(t, d, "SELECT a[1].1 FROM t")
	}
}

func TestOperatorBindingDuckDB(t *testing.T) {
	const sql = "SELECT * FROM read_csv('f.csv', header = true)"
	s := bindingSelect(t, "duckdb", sql)
	arg := s.From[0].TableFunc.Arguments[1].(*ast.NamedArgument)
	if arg.Name != "header" || !arg.Equals || arg.Value.(*ast.LiteralValue).Value != "true" {
		t.Fatalf("%+v", arg)
	}
	// Nested scalar arguments and parenthesized predicates remain comparisons.
	s = bindingSelect(t, "duckdb", "SELECT f(header = true) FROM f(g(header = true), (a = b))")
	bindingBinary(t, s.Columns[0].(*ast.FunctionCall).Arguments[0], "=")
	args := s.From[0].TableFunc.Arguments
	bindingBinary(t, args[0].(*ast.FunctionCall).Arguments[0], "=")
	bindingBinary(t, args[1].(*ast.ParenthesizedExpression).Expr, "=")
	pg := bindingSelect(t, "postgresql", sql)
	bindingBinary(t, pg.From[0].TableFunc.Arguments[1], "=")
}

func TestOperatorBindingCommaJoin(t *testing.T) {
	const sql = "SELECT * FROM a, b JOIN c ON b.id = c.id"
	for _, d := range []keywords.SQLDialect{"generic", "postgresql", "mysql", "mariadb", "sqlserver", "oracle", "sqlite", "snowflake", "bigquery", "redshift", "clickhouse", "duckdb"} {
		t.Run(string(d), func(t *testing.T) {
			s := bindingSelect(t, d, sql)
			if len(s.From) != 2 || s.From[0].Name != "a" || s.From[1].Name != "b" || len(s.Joins) != 1 || s.Joins[0].Left.Name != "b" || s.Joins[0].Right.Name != "c" {
				t.Fatalf("%+v", s.Joins)
			}
		})
	}
	s := bindingSelect(t, "postgresql", "SELECT * FROM a JOIN b ON true, t AS x JOIN c ON x.id = c.id")
	if len(s.Joins) != 3 || !s.Joins[1].Comma || s.Joins[2].Left.Name != "t" || s.Joins[2].Left.Alias != "x" {
		t.Fatalf("%+v", s.Joins)
	}
}

func TestOperatorBindingIndex(t *testing.T) {
	const sql = "CREATE INDEX i ON t (email(4))"
	for _, d := range []keywords.SQLDialect{"mysql", "mariadb"} {
		s := bindingStatement(t, d, sql).(*ast.CreateIndexStatement)
		c := s.Columns[0]
		if c.Column != "email" || c.PrefixLength != 4 || c.Expr != nil || s.SQL() != sql {
			t.Fatalf("%s: %+v", s.SQL(), c)
		}
		bindingReject(t, d, "CREATE INDEX i ON t (email(0))")
	}
	for _, d := range []keywords.SQLDialect{"postgresql", "sqlite", "oracle"} {
		c := bindingStatement(t, d, sql).(*ast.CreateIndexStatement).Columns[0]
		if _, ok := c.Expr.(*ast.FunctionCall); !ok || c.PrefixLength != 0 {
			t.Fatalf("%s: %+v", d, c)
		}
	}
}

func TestOperatorBindingMariaDBComments(t *testing.T) {
	for _, version := range []string{"50700", "80000", "90999", "99999"} {
		sql := "SELECT 1 /*!" + version + " + 2 */"
		s := bindingSelect(t, "mariadb", sql)
		if s.Columns[0].(*ast.LiteralValue).Value != "1" {
			t.Fatal(s.SQL())
		}
		opts := gosqlx.DefaultFormatOptions()
		out, err := gosqlx.FormatWithDialect(sql, opts, "mariadb")
		if err != nil || !strings.Contains(out, "/*!"+version+" + 2 */") {
			t.Fatalf("%s: %q %v", sql, out, err)
		}
		again, err := gosqlx.FormatWithDialect(out, opts, "mariadb")
		if err != nil || again != out {
			t.Fatalf("%s: %q %v", out, again, err)
		}
	}
	for _, sql := range []string{"SELECT 1 /*!50699 + 2 */", "SELECT 1 /*!100000 + 2 */", "SELECT 1 /*M!50700 + 2 */"} {
		bindingBinary(t, bindingSelect(t, "mariadb", sql).Columns[0], "+")
	}
	bindingBinary(t, bindingSelect(t, "mysql", "SELECT 1 /*!50700 + 2 */").Columns[0], "+")
}
