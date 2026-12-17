// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestStringLiteralOperandShapes pins the trees of string literal operands
// around the quoted-string shortcut at the top of parsePrimaryExpression: a
// quoted literal takes it, while introducer strings (q'..', n'..', r'..',
// b'..', E'..', U&'..', _charset'..'), MySQL's BINARY operator and
// dollar-quoted strings still reach their own cases.
func TestStringLiteralOperandShapes(t *testing.T) {
	cases := []struct {
		dialect, sql, want string
	}{
		{"mysql", "SELECT 'binary' 'x'", "[*ast.LiteralValue 'binary' 'x']"},
		{"mysql", "SELECT BINARY 'x'", "[*ast.UnaryExpression BINARY 'x']"},
		{"mysql", "SELECT 'a' AS x, _utf8mb4'z'", "[*ast.AliasedExpression 'a' AS x][*ast.LiteralValue _utf8mb4'z']"},
		{"oracle", "SELECT q'[it's]' FROM dual", "[*ast.LiteralValue q'[it's]']"},
		{"oracle", "SELECT n'abc' FROM dual", "[*ast.LiteralValue N'abc']"},
		{"sqlserver", "SELECT N'abc'", "[*ast.LiteralValue N'abc']"},
		{"bigquery", `SELECT r'a\d', b'xy', "dq"`, `[*ast.LiteralValue r'a\d'][*ast.LiteralValue b'xy'][*ast.LiteralValue 'dq']`},
		{"postgresql", "SELECT data -> 'name' FROM users", "[*ast.BinaryExpression data -> 'name']"},
		{"postgresql", "SELECT 'a' 'b'", "[*ast.LiteralValue 'a' 'b']"},
		{"postgresql", `SELECT E'a\nb', U&'d\0061t'`, `[*ast.LiteralValue E'a\nb'][*ast.UnicodeEscapeExpression U&'d\0061t']`},
		{"postgresql", "SELECT $$abc$$", "[*ast.LiteralValue 'abc']"},
		{"clickhouse", "SELECT 'a' || 'b'", "[*ast.BinaryExpression 'a' || 'b']"},
		{"postgresql", "SELECT '1'::int, 'a' COLLATE \"C\"", "[*ast.CastExpression '1'::int][*ast.CollateExpression 'a' COLLATE \"C\"]"},
		{"postgresql", "SELECT DATE '2024-01-01', INTERVAL '1 day'", "[*ast.TypedLiteral DATE '2024-01-01'][*ast.IntervalExpression INTERVAL '1 day']"},
		{"mysql", "SELECT 'x' = 'y', 'a' LIKE 'b%'", "[*ast.BinaryExpression 'x' = 'y'][*ast.BinaryExpression 'a' LIKE 'b%']"},
	}
	for _, tc := range cases {
		t.Run(tc.dialect+"/"+tc.sql, func(t *testing.T) {
			tree, err := ParseWithDialect(tc.sql, keywords.SQLDialect(tc.dialect))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			stmt, ok := tree.Statements[0].(*ast.SelectStatement)
			if !ok {
				t.Fatalf("expected SelectStatement, got %T", tree.Statements[0])
			}
			got := ""
			for _, col := range stmt.Columns {
				r, ok := col.(interface{ SQL() string })
				if !ok {
					t.Fatalf("column %T has no SQL()", col)
				}
				got += fmt.Sprintf("[%T %s]", col, r.SQL())
			}
			if got != tc.want {
				t.Fatalf("columns = %s, want %s", got, tc.want)
			}
		})
	}
}
