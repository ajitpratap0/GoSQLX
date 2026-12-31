// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestRoutineForm17TSQLCursorOperations(t *testing.T) {
	const sql = `CREATE PROCEDURE p AS
BEGIN
  OPEN c;
  FETCH NEXT FROM c INTO @x;
  FETCH PRIOR FROM GLOBAL c INTO @x, @y;
  FETCH FIRST FROM c;
  FETCH LAST FROM c;
  FETCH ABSOLUTE -2 FROM @c INTO @x;
  FETCH RELATIVE @n FROM @c;
  FETCH @c;
  CLOSE @c;
  DEALLOCATE GLOBAL c;
  OPEN c, extra;
  FETCH ABSOLUTE FROM c INTO @x;
  FETCH RELATIVE 1.5 FROM c INTO @x;
  CLOSE GLOBAL @c;
  DEALLOCATE c, extra;
  SELECT id FROM t;
END;`
	tree := parseWith(t, sql, keywords.DialectSQLServer)
	checkRoutineForm(t, tree, 5, []string{"t"}, []string{"id"})

	var ops []*ast.CursorOpStatement
	ast.Inspect(tree, func(node ast.Node) bool {
		if op, ok := node.(*ast.CursorOpStatement); ok {
			ops = append(ops, op)
		}
		return true
	})
	want := []struct {
		op, cursor, direction string
		global, offset        bool
		into                  []string
	}{
		{op: "OPEN", cursor: "c"},
		{op: "FETCH", cursor: "c", direction: "NEXT", into: []string{"@x"}},
		{op: "FETCH", cursor: "c", direction: "PRIOR", global: true, into: []string{"@x", "@y"}},
		{op: "FETCH", cursor: "c", direction: "FIRST"},
		{op: "FETCH", cursor: "c", direction: "LAST"},
		{op: "FETCH", cursor: "@c", direction: "ABSOLUTE", offset: true, into: []string{"@x"}},
		{op: "FETCH", cursor: "@c", direction: "RELATIVE", offset: true},
		{op: "FETCH", cursor: "@c"},
		{op: "CLOSE", cursor: "@c"},
		{op: "DEALLOCATE", cursor: "c", global: true},
	}
	if len(ops) != len(want) {
		t.Fatalf("decoded %d cursor operations, want %d", len(ops), len(want))
	}
	for i, w := range want {
		op := ops[i]
		if op.Op != w.op || op.Cursor != w.cursor || op.FetchDir != w.direction ||
			op.Global != w.global || (op.Offset != nil) != w.offset || !slices.Equal(op.Into, w.into) {
			t.Errorf("operation %d: %+v, want %+v", i, op, w)
		}
	}

	tree = parseWith(t, "BEGIN OPEN c FETCH NEXT FROM c INTO @x CLOSE c DEALLOCATE c END", keywords.DialectSQLServer)
	checkRoutineForm(t, tree, 0, nil, nil)
}

func TestRoutineForm18TSQLAsDeclarations(t *testing.T) {
	const sql = `BEGIN
  DECLARE @t AS TABLE (id int);
  DECLARE @c AS CURSOR;
  DECLARE @u TABLE (id int);
  DECLARE @d CURSOR;
  DECLARE @bad AS TABLE (id);
  DECLARE @wrong AS CURSOR = 1;
END;`
	tree := parseWith(t, sql, keywords.DialectSQLServer)
	checkRoutineForm(t, tree, 2, nil, nil)

	var vars []*ast.VariableDecl
	ast.Inspect(tree, func(node ast.Node) bool {
		if v, ok := node.(*ast.VariableDecl); ok {
			vars = append(vars, v)
		}
		return true
	})
	if len(vars) != 4 {
		t.Fatalf("decoded %d declarations, want 4", len(vars))
	}
	if vars[0].Name != "@t" || vars[0].TableDef == "" || vars[0].TableDef != vars[2].TableDef ||
		vars[1].Name != "@c" || !vars[1].IsCursor || !vars[3].IsCursor {
		t.Errorf("variables: %+v, %+v, %+v, %+v", vars[0], vars[1], vars[2], vars[3])
	}
}
