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

func TestSnowflakeCoverageStatements(t *testing.T) {
	t.Run("show tables pipe", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "SHOW TABLES LIKE 'a%' IN SCHEMA s ->> SELECT * FROM $1").(*ast.FlowStatement)
		if len(s.Steps) != 2 {
			t.Fatalf("unexpected piped statement: %+v", s)
		}
		show := s.Steps[0].(*ast.SnowflakeShowTablesStatement)
		results := s.Steps[1].(*ast.SelectStatement)
		if show.Scope != "SCHEMA" || show.ScopeName == nil || show.ScopeName.Name != "s" ||
			show.Like.(*ast.LiteralValue).Value != "a%" || !results.From[0].Modifiers.FlowResult {
			t.Fatalf("unexpected show or result reference: %+v, %+v", show, results.From[0])
		}
	})
	t.Run("show tables with schema", func(t *testing.T) {
		sql := "SHOW TABLES IN SCHEMA analytics.public"
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectSnowflake)
		if err != nil {
			t.Fatal(err)
		}
		defer ast.ReleaseAST(tree)
		stmt := tree.Statements[0]
		show, ok := stmt.(*ast.SnowflakeShowTablesStatement)
		if !ok || ast.StatementKind(stmt) != "SHOW" || show.Scope != "SCHEMA" ||
			show.ScopeName == nil || show.ScopeName.Name != "analytics.public" || show.SQL() != sql {
			t.Fatalf("unexpected SHOW TABLES: %#v", stmt)
		}
	})
	t.Run("semantic view", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "CREATE SEMANTIC VIEW v TABLES (t PRIMARY KEY (a)) METRICS (t.c AS COUNT(*))").(*ast.CreateSemanticViewStatement)
		if s.Name.Name != "v" || len(s.Tables) != 1 || s.Tables[0].Table.Name != "t" ||
			len(s.Tables[0].Keys) != 1 || s.Tables[0].Keys[0].Type != "PRIMARY KEY" || s.Tables[0].Keys[0].Columns[0] != "a" ||
			len(s.Metrics) != 1 || s.Metrics[0].Name.Name != "t.c" || s.Metrics[0].Value.(*ast.FunctionCall).Name != "COUNT" ||
			len(s.Children()) != 3 {
			t.Fatalf("unexpected semantic view: %+v", s)
		}
	})
}
