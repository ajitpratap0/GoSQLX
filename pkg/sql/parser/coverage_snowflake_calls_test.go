// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestSnowflakeCoverageCalls(t *testing.T) {
	t.Run("dynamic function", func(t *testing.T) {
		// ClickHouse accepts a different form with two lists, as a
		// parametric aggregate. Only Snowflake marks a dynamic identifier.
		s := snowflakeCoverageStatement(t, "SELECT IDENTIFIER('f')(1)", keywords.DialectClickHouse).(*ast.SelectStatement)
		f := s.Columns[0].(*ast.FunctionCall)
		if f.Extras == nil || !f.Extras.DynamicIdentifier || len(f.Parameters) != 1 ||
			f.Parameters[0].(*ast.LiteralValue).Value != "f" || len(f.Arguments) != 1 || len(f.Children()) != 2 {
			t.Fatalf("unexpected dynamic call: %+v", f)
		}
	})
	t.Run("model expression", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "SELECT model!PREDICT(INPUT_DATA => {*}) FROM t").(*ast.SelectStatement)
		c := s.Columns[0].(*ast.ModelMethodCall)
		arg := c.Method.Arguments[0].(*ast.NamedArgument)
		if c.Model.Name != "model" || c.Method.Name != "PREDICT" || arg.Name != "INPUT_DATA" ||
			arg.Value.(*ast.ObjectLiteral).Wildcard == nil || len(c.Children()) != 2 {
			t.Fatalf("unexpected prediction: %+v", c)
		}
	})
	t.Run("model procedure", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "CALL model!FORECAST(FORECASTING_PERIODS => 3)").(*ast.CallStatement)
		c := s.ModelMethod
		arg := c.Method.Arguments[0].(*ast.NamedArgument)
		if c.Model.Name != "model" || c.Method.Name != "FORECAST" || arg.Name != "FORECASTING_PERIODS" ||
			arg.Value.(*ast.LiteralValue).Value != "3" || len(s.Children()) != 1 {
			t.Fatalf("unexpected forecast: %+v", c)
		}
	})
	t.Run("object wildcards", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "SELECT {t.*}, {* ILIKE 'a%'} FROM t").(*ast.SelectStatement)
		qualified := s.Columns[0].(*ast.ObjectLiteral).Wildcard.(*ast.Identifier)
		filter := s.Columns[1].(*ast.ObjectLiteral).Wildcard.(*ast.StarExpression)
		if qualified.Table != "t" || qualified.Name != "*" || filter.Ilike.(*ast.LiteralValue).Value != "a%" {
			t.Fatalf("unexpected wildcards: %+v, %+v", qualified, filter)
		}
	})
	t.Run("qualified object exclusion", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, `SELECT {t.* EXCLUDE "MiXeD"} FROM t`).(*ast.SelectStatement)
		exclusion := s.Columns[0].(*ast.ObjectLiteral).Wildcard.(*ast.ObjectWildcardExclusion)
		if exclusion.Star.Table != "t" || len(exclusion.Columns) != 1 || exclusion.Columns[0] != "MiXeD" ||
			!exclusion.ColumnQuotes[0].Part(0) || exclusion.Parenthesized {
			t.Fatalf("unexpected object exclusion: %+v", exclusion)
		}
	})
	t.Run("table binding", func(t *testing.T) {
		// Oracle and SQLite accept ordinary table functions with a
		// bind argument. In Snowflake this bind supplies an object name.
		s := snowflakeCoverageStatement(t, "SELECT * FROM TABLE(:b)", keywords.DialectOracle, keywords.DialectSQLite).(*ast.SelectStatement)
		call := s.From[0].TableFunc
		b := call.Arguments[0].(*ast.LiteralValue)
		if call.Name != "TABLE" || call.Extras == nil || !call.Extras.NamedObjectBinding || b.Value != ":b" || b.Type != "placeholder" || b.SourcePos().Column != 21 {
			t.Fatalf("unexpected TABLE binding: %+v", b)
		}
	})
}
