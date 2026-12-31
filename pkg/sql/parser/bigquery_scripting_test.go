// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func checkedBigQueryStatement(t *testing.T, sql string) ast.Statement {
	t.Helper()
	tree, err := ParseWithDialect(sql, keywords.DialectBigQuery)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	if len(tree.Statements) != 1 || len(tree.UncheckedStatements()) != 0 {
		t.Fatalf("%s: got %d statements, unchecked %v", sql, len(tree.Statements), tree.UncheckedStatements())
	}
	return tree.Statements[0]
}

func TestBigQueryScriptingFunction(t *testing.T) {
	s := checkedBigQueryStatement(t, "CREATE OR REPLACE TEMP FUNCTION f(x ANY TYPE, y INT64) RETURNS INT64 OPTIONS(description='sum') AS (x + y)").(*ast.CreateRoutineStatement)
	b := s.BigQuery
	if !b.OrReplace || b.Temporary != "TEMP" || b.Returns != "INT64" || len(b.Options) != 1 || len(s.Params) != 2 || s.Params[0].DataType != "ANY TYPE" || s.Text != "" {
		t.Fatalf("unexpected routine: %+v, %+v", s, b)
	}
	body := b.Expression.(*ast.BinaryExpression)
	children := s.Children()
	if len(children) != 5 || children[3] != &b.Options[0] || children[4] != body {
		t.Fatalf("children: %v", children)
	}
	body.Operator = "-"
	if !strings.Contains(s.SQL(), "x - y") {
		t.Fatal(s.SQL())
	}
	js := checkedBigQueryStatement(t, "CREATE FUNCTION d.f(x FLOAT64) RETURNS FLOAT64 LANGUAGE js AS 'return x;'").(*ast.CreateRoutineStatement)
	if js.BigQuery.Language != "js" || js.BigQuery.Expression.(*ast.LiteralValue).Value != "return x;" {
		t.Fatal(js.SQL())
	}
}

func TestBigQueryScriptingDeclare(t *testing.T) {
	s := checkedBigQueryStatement(t, "DECLARE x, y INT64 DEFAULT 1 + 2").(*ast.DeclareStatement)
	if !s.BigQuery || len(s.Vars) != 2 || s.Vars[0].Name != "x" || s.Vars[1].DataType != "INT64" || s.Text != "" {
		t.Fatalf("%+v", s)
	}
	s.Vars[1].Default.(*ast.BinaryExpression).Operator = "-"
	if s.SQL() != "DECLARE x, y INT64 DEFAULT 1 - 2" {
		t.Fatal(s.SQL())
	}
}

func rejectScript(t *testing.T, d keywords.SQLDialect, sql string) {
	t.Helper()
	if tree, err := ParseWithDialect(sql, d); err == nil {
		defer ast.ReleaseAST(tree)
		t.Errorf("%s accepted %q as %T", d, sql, tree.Statements[0])
	}
}

func TestBigQueryScriptingReject(t *testing.T) {
	for _, sql := range []string{
		"DECLARE x", "DECLARE x DEFAULT", "DECLARE x INT64 = 1",
		"CREATE FUNCTION f(x) AS (x)", "CREATE FUNCTION f() AS ()",
		"CREATE FUNCTION f() AS (1 + )", "CREATE FUNCTION f() AS 'code'",
		"CREATE FUNCTION f() RETURNS INT64 LANGUAGE js AS (1)",
		"CREATE FUNCTION f() OPTIONS(description) AS (1)",
		"CREATE OR REPLACE FUNCTION IF NOT EXISTS f() AS (1)",
	} {
		rejectScript(t, keywords.DialectBigQuery, sql)
	}
	for _, d := range []keywords.SQLDialect{keywords.DialectSQLite, keywords.DialectMySQL} {
		rejectScript(t, d, "DECLARE x, y STRING")
		rejectScript(t, d, "CREATE TEMP FUNCTION f(x ANY TYPE) AS (x + 1)")
	}
}
