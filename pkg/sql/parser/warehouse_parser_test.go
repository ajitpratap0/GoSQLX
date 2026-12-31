// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"errors"
	"strings"
	"testing"

	sqlerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

type warehouseSyntaxCase struct {
	name    string
	sql     string
	message string
	line    int
	column  int
}

func checkWarehouseSyntaxErrors(t *testing.T, dialect keywords.SQLDialect, cases []warehouseSyntaxCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tc.sql, dialect)
			defer ast.ReleaseAST(tree)

			var syntaxErr *sqlerrors.Error
			if !errors.As(err, &syntaxErr) {
				t.Fatalf("%q: expected a structured syntax error, got %v", tc.sql, err)
			}
			if !strings.Contains(syntaxErr.Message, tc.message) {
				t.Errorf("%q: error message = %q, want it to contain %q", tc.sql, syntaxErr.Message, tc.message)
			}
			loc := syntaxErr.Location
			if loc.Line != tc.line || loc.Column != tc.column {
				t.Errorf("%q: error at %d:%d, want %d:%d", tc.sql, loc.Line, loc.Column, tc.line, tc.column)
			}
		})
	}
}

func parseWarehouseStatement[T interface {
	ast.Statement
	SQL() string
}](t *testing.T, dialect keywords.SQLDialect, sql string) T {
	t.Helper()
	stmt := warehouseTree[T](t, dialect, sql)
	if got := stmt.SQL(); got != sql {
		t.Errorf("render %q: got %q", sql, got)
	}
	return stmt
}
