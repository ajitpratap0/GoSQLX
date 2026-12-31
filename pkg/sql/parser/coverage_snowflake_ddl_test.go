// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestSnowflakeCoverageDDL(t *testing.T) {
	t.Run("identity options", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "CREATE TABLE t (id INT IDENTITY START WITH = 2 INCREMENT BY = 3)").(*ast.CreateTableStatement)
		c := &s.Columns[0].Constraints[0]
		options, ok := c.Expr.(*ast.SnowflakeIdentityOptions)
		if c.Type != "IDENTITY" || !ok || !options.With || !options.By || !options.StartEquals ||
			!options.IncrementEquals || options.Start != "2" || options.Increment != "3" || len(c.Children()) != 1 {
			t.Fatalf("unexpected identity: %+v", c)
		}
	})
	t.Run("per column if not exists", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "ALTER TABLE t ADD COLUMN IF NOT EXISTS a INT, IF NOT EXISTS b INT").(*ast.AlterStatement)
		add := s.Operation.(*ast.AlterTableOperation)
		if !add.IfNotExists || len(add.ColumnDefs) != 2 || !add.ColumnDefs[1].IfNotExists || add.ColumnDefs[1].Name != "b" {
			t.Fatalf("unexpected ALTER operation: %+v", add)
		}
	})
	t.Run("materialized view copy grants", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "CREATE MATERIALIZED VIEW v COPY GRANTS (a, b) AS SELECT 1, 2").(*ast.CreateMaterializedViewStatement)
		if !s.CopyGrantsBeforeColumns || len(s.Columns) != 2 || s.Columns[1] != "b" {
			t.Fatalf("unexpected materialized view: %+v", s)
		}
	})
	t.Run("cast object", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "SELECT CAST(a AS OBJECT(x INT) RENAME FIELDS) FROM t").(*ast.SelectStatement)
		cast := s.Columns[0].(*ast.CastExpression)
		if cast.ObjectFields != ast.CastRenameFields || cast.Type != "OBJECT(x INT)" || len(cast.Children()) != 1 {
			t.Fatalf("unexpected CAST: %+v", cast)
		}
	})
	t.Run("foreign key", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "CREATE TABLE t (a INT FOREIGN KEY REFERENCES u (a))", keywords.DialectSQLServer).(*ast.CreateTableStatement)
		c := &s.Columns[0].Constraints[0]
		if c.Type != "REFERENCES" || c.Keyword != "FOREIGN KEY" || c.References == nil || c.References.Table != "u" ||
			len(c.References.Columns) != 1 || len(c.Children()) != 1 {
			t.Fatalf("unexpected REFERENCES: %+v", c)
		}
	})
	t.Run("copy tags", func(t *testing.T) {
		s := snowflakeCoverageStatement(t, "CREATE TABLE a LIKE b COPY TAGS").(*ast.CreateTableStatement)
		if s.Like != "b" || len(s.Options) != 1 || s.Options[0].Name != "COPY TAGS" || s.Options[0].Form != ast.TableOptionFlag {
			t.Fatalf("unexpected LIKE: %+v", s)
		}
	})
}
