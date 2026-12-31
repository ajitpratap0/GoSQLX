// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestWarehouseSQLiteJSONCollation(t *testing.T) {
	s := warehouseTree[*ast.SelectStatement](t, keywords.DialectSQLite,
		"SELECT a COLLATE NOCASE -> 'b' COLLATE BINARY ->> 0, a || b -> 'c' FROM t")
	outer := s.Columns[0].(*ast.BinaryExpression)
	inner := outer.Left.(*ast.BinaryExpression)
	left := inner.Left.(*ast.CollateExpression)
	right := inner.Right.(*ast.CollateExpression)
	if outer.Operator != "->>" || inner.Operator != "->" || left.Collation != "NOCASE" || right.Collation != "BINARY" {
		t.Fatalf("unexpected JSON tree: %s", outer.SQL())
	}
	arrow := s.Columns[1].(*ast.BinaryExpression)
	if arrow.Operator != "->" || arrow.Left.(*ast.BinaryExpression).Operator != "||" {
		t.Fatalf("unexpected concatenation precedence: %s", arrow.SQL())
	}
}

func TestWarehouseSQLiteConflictDirection(t *testing.T) {
	const sql = "INSERT INTO t VALUES (1) ON CONFLICT (lower(a) COLLATE NOCASE ASC, b DESC, c) DO NOTHING"
	s := warehouseTree[*ast.InsertStatement](t, keywords.DialectSQLite, sql)
	asc := s.OnConflict.Target[0].(*ast.ConflictIndexTerm)
	desc := s.OnConflict.Target[1].(*ast.ConflictIndexTerm)
	if asc.Descending || !desc.Descending || asc.Expr.(*ast.CollateExpression).Collation != "NOCASE" {
		t.Fatalf("unexpected conflict targets: %s", s.SQL())
	}
	if _, ok := s.OnConflict.Target[2].(*ast.Identifier); !ok {
		t.Fatalf("unsorted target changed: %#v", s.OnConflict.Target[2])
	}
	for _, other := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectDuckDB, keywords.DialectGeneric} {
		if tree, err := parser.ParseWithDialect(sql, other); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s accepted SQLite conflict directions", other)
		}
	}
}
