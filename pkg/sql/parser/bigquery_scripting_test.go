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

func TestBigQueryScriptingRawJS(t *testing.T) {
	sql := `CREATE OR REPLACE TEMPORARY FUNCTION f(x STRING) RETURNS STRING LANGUAGE js OPTIONS(library=['gs://test/a.js']) AS r"""return x.replace(/\s/g, '');"""`
	s := checkedBigQueryStatement(t, sql).(*ast.CreateRoutineStatement)
	lit := s.BigQuery.Expression.(*ast.LiteralValue)
	if lit.DialectExtras().Prefix != "r" || lit.Value != `return x.replace(/\s/g, '');` || bqRender(t, s.SQL()) != s.SQL() {
		t.Error(s.SQL())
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
		"CREATE FUNCTION f() RETURNS INT64 LANGUAGE js AS b'return 1;'",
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

func TestBigQueryScriptingProcedure(t *testing.T) {
	routine := checkedBigQueryStatement(t, "CREATE OR REPLACE PROCEDURE ds.p(IN x INT64, OUT y INT64, INOUT state STRING) OPTIONS(strict_mode=false) BEGIN DECLARE n DEFAULT 0; SET y = (SELECT MAX(amount) FROM sales); EXCEPTION WHEN ERROR THEN SELECT 2; RAISE; END").(*ast.CreateRoutineStatement)
	if !routine.BigQuery.OrReplace || len(routine.BigQuery.Options) != 1 || routine.Params[0].Mode != "IN" || routine.Params[1].Mode != "OUT" || routine.Params[2].Mode != "INOUT" {
		t.Fatal(routine.SQL())
	}
	s := routine.Body[0].(*ast.ProcedureStatement)
	if !s.BigQuery || s.Text != "" || len(s.Parts) != 2 || s.Parts[1].Word != "EXCEPTION" || len(s.Parts[1].Statements) != 2 {
		t.Fatal(s.SQL())
	}
	body := s.Parts[0].Statements
	if _, ok := body[0].(*ast.DeclareStatement); !ok {
		t.Errorf("declare %T", body[0])
	}
	set := body[1].(*ast.SetVariableStatement)
	if set.Variable != "y" || set.Value == nil || len(set.Children()) != 1 {
		t.Errorf("set %+v", set)
	}
	handler := s.Parts[1].Statements[0].(*ast.SelectStatement)
	if handler == nil || s.Parts[1].Statements[1].TokenLiteral() != "RAISE" {
		t.Fatal(s.SQL())
	}
	set.Variable = "changed"
	if !strings.Contains(routine.SQL(), "SET changed = (SELECT") {
		t.Error(routine.SQL())
	}
}

func TestBigQueryScriptingNestedBlocks(t *testing.T) {
	loop := checkedBigQueryStatement(t, "outer_loop: FOR r IN (SELECT a FROM src) DO IF r.a > 1 THEN WHILE x < 2 DO SET x = x + 1; END WHILE; ELSEIF r.a = 0 THEN REPEAT SET x = x - 1; UNTIL x = 0 END REPEAT; ELSE LEAVE outer_loop; END IF; END FOR outer_loop").(*ast.ProcedureStatement)
	if loop.Names[0] != "r" || loop.EndLabel != "outer_loop" || loop.Label != loop.EndLabel || loop.Children()[0] != loop.Query {
		t.Fatal(loop.SQL())
	}
	if _, ok := loop.Query.(*ast.SelectStatement); !ok {
		t.Errorf("FOR query %T", loop.Query)
	}
	branches := loop.Parts[0].Statements[0].(*ast.ProcedureStatement).Parts
	if len(branches) != 3 || branches[0].Condition == nil || branches[1].Word != "ELSEIF" || branches[2].Word != "ELSE" {
		t.Fatal(loop.SQL())
	}
	while := branches[0].Statements[0].(*ast.ProcedureStatement)
	repeat := branches[1].Statements[0].(*ast.ProcedureStatement)
	if while.Parts[0].Condition == nil || repeat.Parts[1].Condition == nil || repeat.Parts[1].Word != "UNTIL" {
		t.Fatal(loop.SQL())
	}
	leave := branches[2].Statements[0].(*ast.BreakStatement)
	if leave.Keyword != "LEAVE" || leave.Label != "outer_loop" {
		t.Fatal(leave.SQL())
	}
	if got := bqRender(t, loop.SQL()); got != loop.SQL() {
		t.Errorf("unstable loop: %s", got)
	}
}

func TestBigQueryScriptingInvalidBlocks(t *testing.T) {
	for _, sql := range []string{
		"CREATE TEMP PROCEDURE d.p() BEGIN SELECT 1; END",
		"CREATE PROCEDURE p() BEGIN SELECT FROM; END",
		"CREATE PROCEDURE p() BEGIN SET x = ; END",
		"BEGIN SELECT 1; EXCEPTION WHEN OTHERS THEN SELECT 2; END",
		"BEGIN SELECT 1; DECLARE n INT64; END",
		"BEGIN IF TRUE THEN SELECT 1; END IF END",
		"BEGIN BREAK; END", "BEGIN RAISE; END",
		"IF x THEN SELECT 1; ELSEIF THEN SELECT 2; END IF",
		"WHILE TRUE DO SET x = 0 END WHILE",
		"lbl: LOOP lbl: LOOP BREAK; END LOOP; END LOOP",
		"LOOP LEAVE bad; END LOOP", "lbl: LOOP BREAK; END LOOP other",
		"REPEAT SELECT 1; END REPEAT",
		"FOR r IN (1) DO SELECT 1; END FOR",
	} {
		rejectScript(t, keywords.DialectBigQuery, sql)
	}
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLite} {
		for _, sql := range []string{
			"BEGIN SELECT 1; EXCEPTION WHEN ERROR THEN SELECT 2; END",
			"WHILE x < 10 DO SET x = x + 1; END WHILE",
			"LOOP SELECT 1; LEAVE; END LOOP",
			"REPEAT SET x = x + 1; UNTIL x > 3 END REPEAT",
			"FOR r IN (SELECT 1 AS a) DO SELECT r.a; END FOR",
			"IF x > 1 THEN SELECT 1; ELSEIF x > 0 THEN SELECT 2; ELSE SELECT 3; END IF",
		} {
			rejectScript(t, d, sql)
		}
	}
}

func TestBigQueryScriptingGates(t *testing.T) {
	rejectScript(t, keywords.DialectDuckDB, "CREATE FUNCTION d.f(x ANY TYPE) AS (x)")
	rejectScript(t, keywords.DialectDuckDB, "CREATE TEMP FUNCTION f(x INT64) RETURNS INT64 LANGUAGE js AS 'return x;'")
	for _, d := range []keywords.SQLDialect{
		keywords.DialectPostgreSQL, keywords.DialectSQLite, keywords.DialectOracle,
		keywords.DialectRedshift, keywords.DialectSQLServer, keywords.DialectClickHouse, keywords.DialectSnowflake,
	} {
		for _, sql := range []string{
			"DECLARE x INT64 DEFAULT 1", "DECLARE x, y STRING",
			"CREATE TEMP FUNCTION f(x INT64) AS (x + 1)",
			"CREATE TEMP FUNCTION f(x INT64) RETURNS INT64 LANGUAGE js AS 'return x;'",
			"CREATE FUNCTION d.f(x ANY TYPE) AS (x)",
			"CREATE PROCEDURE d.p(x INT64) BEGIN SELECT x; END",
		} {
			rejectScript(t, d, sql)
		}
	}
}

func TestBigQueryScriptingVariants(t *testing.T) {
	for _, sql := range []string{
		"BEGIN END",
		"BEGIN L: LOOP BREAK L; END LOOP L; END",
		"DECLARE r RANGE<DATE> DEFAULT RANGE<DATE> '[2020-01-01, 2020-02-01)'",
		"CREATE FUNCTION d.f(r RANGE<TIMESTAMP>) RETURNS RANGE<TIMESTAMP> AS (r)",
		"CREATE TEMP FUNCTION f(x INT64) AS (IF(x < 0, -x, x))",
		"BEGIN SELECT 1; EXCEPTION WHEN ERROR THEN RAISE USING MESSAGE = @@error.message; END",
	} {
		checkedBigQueryStatement(t, sql)
	}
}
