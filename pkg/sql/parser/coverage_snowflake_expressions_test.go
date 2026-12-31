// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func snowflakeCoverageStatement(t *testing.T, sql string, alsoAccepted ...keywords.SQLDialect) ast.Statement {
	t.Helper()
	tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectSnowflake)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	if unchecked := tree.UncheckedStatements(); len(unchecked) != 0 {
		t.Fatalf("unchecked: %v", unchecked)
	}
	for _, d := range keywords.AllDialects() {
		if d == keywords.DialectSnowflake || containsDialect(alsoAccepted, d) {
			continue
		}
		other, err := gosqlx.ParseWithDialect(sql, d)
		if err == nil {
			if len(other.UncheckedStatements()) == 0 {
				t.Errorf("%s accepted %s", d, sql)
			}
			ast.ReleaseAST(other)
		}
	}
	if len(tree.Statements) != 1 {
		t.Fatalf("got %d statements, want one", len(tree.Statements))
	}
	return tree.Statements[0]
}

func containsDialect(ds []keywords.SQLDialect, d keywords.SQLDialect) bool {
	for _, candidate := range ds {
		if candidate == d {
			return true
		}
	}
	return false
}

func TestSnowflakeCoverageExpressionClauses(t *testing.T) {
	t.Run("quantified escape", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "SELECT * FROM t WHERE x ILIKE ANY ('a%', 'b%') ESCAPE '!'").(*ast.SelectStatement)
		predicate := s.Where.(*ast.BinaryExpression)
		if predicate.Operator != "ILIKE ANY" || predicate.Extras == nil || predicate.Extras.Escape.(*ast.LiteralValue).SQL() != "'!'" || len(predicate.Children()) != 3 {
			t.Fatalf("unexpected predicate: %+v", predicate)
		}
	})
	t.Run("changes end", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "SELECT * FROM t CHANGES (INFORMATION => DEFAULT) AT (TIMESTAMP => '2020-01-01'::TIMESTAMP) END (OFFSET => -60)").(*ast.SelectStatement)
		changes := s.From[0].TimeTravel
		if changes.Kind != "CHANGES" || len(changes.Chained) != 2 ||
			changes.Chained[0].Kind != "AT" || changes.Chained[1].Kind != "END" ||
			changes.Chained[1].Named["OFFSET"].(interface{ SQL() string }).SQL() != "-60" || len(changes.Children()) != 3 {
			t.Fatalf("unexpected change interval: %+v", changes)
		}
	})
	t.Run("nth value", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "SELECT NTH_VALUE(a, 2) FROM LAST IGNORE NULLS OVER (ORDER BY b) FROM t", keywords.DialectOracle).(*ast.SelectStatement)
		call := s.Columns[0].(*ast.FunctionCall)
		if call.Extras == nil || call.Extras.NthValueFrom != ast.NthValueFromLast ||
			call.NullTreatment != "IGNORE NULLS" || len(call.Over.OrderBy) != 1 {
			t.Fatalf("unexpected NTH_VALUE: %+v", call)
		}
	})
}
