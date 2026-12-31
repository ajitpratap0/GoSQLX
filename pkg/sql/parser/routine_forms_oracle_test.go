// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func checkRoutineForm(t *testing.T, tree *ast.AST, unchecked int, tables, columns []string) {
	t.Helper()
	if got := tree.UncheckedStatements(); len(got) != unchecked {
		t.Errorf("unchecked statements: %+v, want %d", got, unchecked)
	}
	if got := gosqlx.ExtractTables(tree); !slices.Equal(got, tables) {
		t.Errorf("tables: %v, want %v", got, tables)
	}
	if got := gosqlx.ExtractColumns(tree); !slices.Equal(got, columns) {
		t.Errorf("columns: %v, want %v", got, columns)
	}
}

func TestRoutineForm13OracleCollectionExists(t *testing.T) {
	const prefix = "DECLARE TYPE nums IS TABLE OF NUMBER; v nums := nums(1); "
	valid := prefix + "BEGIN IF v.EXISTS(1) THEN COMMIT WORK; DELETE FROM orders; END IF; END;"
	tree := parseWith(t, valid, keywords.DialectOracle)
	checkRoutineForm(t, tree, 0, []string{"orders"}, nil)

	for _, args := range []string{"", "1, 2"} {
		invalid := prefix + "BEGIN IF v.EXISTS(" + args + ") THEN DELETE FROM orders; END IF; END;"
		tree := parseWith(t, invalid, keywords.DialectOracle)
		checkRoutineForm(t, tree, 1, nil, nil)
	}
}

func TestRoutineForm14OracleReturningBulkCollect(t *testing.T) {
	const sql = `DECLARE
  TYPE ids IS TABLE OF NUMBER;
  v ids;
BEGIN
  DELETE FROM orders RETURNING id BULK COLLECT INTO v;
  UPDATE t SET a=1 RETURNING id BULK COLLECT INTO v;
  DELETE FROM bad RETURNING id BULK COLLECT INTO;
  UPDATE bad SET a=1 RETURNING id BULK INTO v;
END;`
	tree := parseWith(t, sql, keywords.DialectOracle)
	checkRoutineForm(t, tree, 2, []string{"orders", "t"}, []string{"a", "id"})

	for _, sql := range []string{
		"BEGIN DELETE FROM orders RETURNING id BULK COLLECT INTO v; END;",
		"BEGIN UPDATE t SET a=1 RETURNING id BULK COLLECT INTO v; END;",
	} {
		tree := parseWith(t, sql, keywords.DialectOracle)
		if got := tree.UncheckedStatements(); len(got) != 0 {
			t.Errorf("%s: unchecked statements: %+v", sql, got)
		}
	}
}

func TestRoutineForm20OracleIndexedAssignment(t *testing.T) {
	const sql = `DECLARE
  TYPE inner_row IS RECORD (b NUMBER);
  TYPE outer_row IS RECORD (a inner_row);
  TYPE rows_t IS TABLE OF outer_row;
  TYPE numbers IS TABLE OF NUMBER;
  TYPE matrix IS TABLE OF numbers;
  v rows_t;
  w matrix;
  i PLS_INTEGER := 1;
BEGIN
  v(1).a := v(i).a;
  v(i).a.b := 1;
  w(1)(2) := 3;
  v(1).a. := 2;
  w(1)(2,) := 3;
  UPDATE t SET id = i;
END;`
	tree := parseWith(t, sql, keywords.DialectOracle)
	checkRoutineForm(t, tree, 2, []string{"t"}, []string{"id"})
	b := plsqlBody(t, tree.Statements[0])
	block := procedural(t, b.Statements[0], "DECLARE")
	executable := block.Parts[1].Statements
	for _, stmt := range executable[:3] {
		if s := procedural(t, stmt, "ASSIGN"); len(s.Exprs) != 2 {
			t.Errorf("assignment operands: %v", s.Exprs)
		}
	}
}

func TestRoutineForm21OracleSubtypeDeclarations(t *testing.T) {
	for _, sql := range []string{
		"CREATE PACKAGE p AS %s END p;",
		"CREATE PACKAGE BODY p AS %s BEGIN NULL; END p;",
		"DECLARE %s BEGIN NULL; END;",
	} {
		t.Run(sql, func(t *testing.T) {
			const declarations = `SUBTYPE id_t IS NUMBER;
SUBTYPE required_id IS NUMBER NOT NULL;
SUBTYPE small_id IS NUMBER RANGE 1..10 NOT NULL;
SUBTYPE broken IS NUMBER RANGE 1..;
SUBTYPE missing_type NUMBER;`
			tree := parseWith(t, fmt.Sprintf(sql, declarations), keywords.DialectOracle)
			checkRoutineForm(t, tree, 2, nil, nil)
			b := plsqlBody(t, tree.Statements[0])
			names, decls := b.Names, b.Declarations
			if decls == nil {
				block := procedural(t, b.Statements[0], "DECLARE")
				names, decls = block.Names, &block.Parts[0]
			}
			for i, want := range []string{"id_t", "required_id", "small_id"} {
				if len(names) <= i || names[i] != want {
					t.Fatalf("declarations do not bind %q: %v", want, names)
				}
				procedural(t, decls.Statements[i], "SUBTYPE")
			}
		})
	}
}
