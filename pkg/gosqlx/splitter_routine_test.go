// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The parser and the splitter each find the AS before a T-SQL routine body.
// An open body runs to the end of the batch and a block body ends at its END,
// so taking another AS for it moves the boundary.
func TestSplitTSQLRoutineHeadersLikeParser(t *testing.T) {
	bodies := []struct {
		sql  string
		want int
	}{
		{"SELECT 1; SELECT 2", 1},
		{"BEGIN SELECT 1; END; SELECT 2", 2},
		{"; BEGIN SELECT 1; END; SELECT 2", 1},
		{"BEGIN TRAN; COMMIT", 1},
	}
	for _, header := range []string{
		"CREATE PROC p AS ",
		"CREATE PROC p WITH EXECUTE AS OWNER AS ",
		"CREATE PROC p WITH EXEC AS 'u', RECOMPILE AS ",
		"CREATE PROC p WITH EXECUTE /* c */ AS OWNER AS ",
		"CREATE PROC p @p AS INT AS ",
		"CREATE PROC p @p /* c */ AS INT, @q INT AS ",
		"CREATE PROC p @p -- AS\n AS INT AS ",
		"CREATE PROC p (@p AS INT = 1, @q VARCHAR(10) = 'AS') AS ",
		"CREATE PROC p @p INT = NULL OUTPUT AS ",
		"CREATE PROC [AS] AS ",
		"CREATE PROC dbo.[AS] @p AS INT AS ",
		`CREATE PROC "AS" AS `,
		"CREATE OR ALTER PROC p AS ",
		"ALTER PROCEDURE p @as INT AS ",
		"CREATE TRIGGER g ON t WITH EXECUTE AS SELF AFTER INSERT AS ",
	} {
		for _, body := range bodies {
			sql := header + body.sql
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Errorf("%q: %v", sql, err)
				continue
			}
			if got := len(tree.Statements); got != body.want {
				t.Errorf("%q: the parser reads %d statements, want %d", sql, got, body.want)
			}
			ast.ReleaseAST(tree)
			if got := len(SplitStatements(sql, "sqlserver")); got != body.want {
				t.Errorf("%q: the splitter reads %d statements, want %d", sql, got, body.want)
			}
		}
	}
}
