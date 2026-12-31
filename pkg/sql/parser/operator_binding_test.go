// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"strings"
	"testing"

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
