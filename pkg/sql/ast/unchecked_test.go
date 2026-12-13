// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ast_test

import (
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func TestUncheckedStatements(t *testing.T) {
	util := func(kind string, line int) *ast.UtilityStatement {
		return &ast.UtilityStatement{Kind: kind, Text: kind + " ...", Pos: models.Location{Line: line, Column: 1}}
	}
	with := func(declarations string, line int) *ast.SelectStatement {
		return &ast.SelectStatement{With: &ast.WithClause{
			Declarations: declarations,
			Pos:          models.Location{Line: line, Column: 1},
		}}
	}
	type want struct {
		index int
		kind  string
		line  int
	}
	cases := []struct {
		name  string
		stmts []ast.Statement
		want  []want
	}{
		{"WITH without declarations", []ast.Statement{with("", 1)}, nil},
		{
			"Oracle WITH reports only the first declaration per clause",
			[]ast.Statement{
				with("", 1),
				with("FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END;", 3),
				with("pRoCeDuRe p IS BEGIN NULL; END; FUNCTION f RETURN NUMBER IS BEGIN RETURN 2; END;", 6),
			},
			[]want{{1, "WITH FUNCTION", 3}, {2, "WITH PROCEDURE", 6}},
		},
		{"top level GRANT is not procedural", []ast.Statement{util("GRANT", 1)}, nil},
		{"top level SHOW", []ast.Statement{util("SHOW", 1)}, nil},
		{"typed leaf only", []ast.Statement{&ast.PrintStatement{}}, nil},
		{"top level BEGIN block", []ast.Statement{util("BEGIN", 1)}, []want{{0, "BEGIN", 1}}},
		{"PL/SQL DECLARE", []ast.Statement{util("DECLARE", 3)}, []want{{0, "DECLARE", 3}}},
		{"MySQL routine", []ast.Statement{util("CREATE PROCEDURE", 2)}, []want{{0, "CREATE PROCEDURE", 2}}},
		{"package body", []ast.Statement{util("CREATE PACKAGE BODY", 2)}, []want{{0, "CREATE PACKAGE BODY", 2}}},
		{"T-SQL CREATE PROC", []ast.Statement{util("CREATE PROC", 1)}, []want{{0, "CREATE PROC", 1}}},
		{"ALTER PROCEDURE", []ast.Statement{util("ALTER PROCEDURE", 1)}, []want{{0, "ALTER PROCEDURE", 1}}},
		{"ALTER FUNCTION", []ast.Statement{util("ALTER FUNCTION", 1)}, []want{{0, "ALTER FUNCTION", 1}}},
		{"ALTER TRIGGER", []ast.Statement{util("ALTER TRIGGER", 1)}, []want{{0, "ALTER TRIGGER", 1}}},
		{"ALTER VIEW is not procedural", []ast.Statement{util("ALTER VIEW", 1)}, nil},
		{"IF fallback", []ast.Statement{util("IF", 4)}, []want{{0, "IF", 4}}},
		{"CREATE VIEW is not procedural", []ast.Statement{util("CREATE VIEW", 1)}, nil},
		{
			"typed block with opaque leaf",
			[]ast.Statement{&ast.BlockStatement{Body: []ast.Statement{&ast.PrintStatement{}, util("WAITFOR", 5)}}},
			[]want{{0, "WAITFOR", 5}},
		},
		{
			"nested blocks report every leaf in source order",
			[]ast.Statement{
				util("GRANT", 1),
				&ast.BlockStatement{Body: []ast.Statement{
					&ast.BlockStatement{Body: []ast.Statement{util("WAITFOR", 9)}},
					util("DBCC", 3),
				}},
				util("BEGIN", 12),
			},
			[]want{{1, "DBCC", 3}, {1, "WAITFOR", 9}, {2, "BEGIN", 12}},
		},
		{
			"try and catch",
			[]ast.Statement{&ast.TryCatchStatement{Try: []ast.Statement{util("X", 2)}, Catch: []ast.Statement{util("Y", 4)}}},
			[]want{{0, "unknown", 2}, {0, "unknown", 4}},
		},
		{
			"routine body",
			[]ast.Statement{&ast.CreateRoutineStatement{Body: []ast.Statement{&ast.BlockStatement{Body: []ast.Statement{util("Z", 7)}}}}},
			[]want{{0, "unknown", 7}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := &ast.AST{Statements: tc.stmts}
			var got []want
			for _, u := range tree.UncheckedStatements() {
				got = append(got, want{u.Index, u.Kind, u.Pos.Line})
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
			if (len(tc.want) > 0) != (len(got) > 0) {
				t.Errorf("inconsistent result")
			}
		})
	}
}

func TestUncheckedStatementsSharedNodeReportedOnce(t *testing.T) {
	leaf := &ast.UtilityStatement{Kind: "WAITFOR", Pos: models.Location{Line: 2, Column: 1}}
	block := &ast.BlockStatement{Body: []ast.Statement{leaf, leaf}}
	tree := &ast.AST{Statements: []ast.Statement{block}}
	if got := tree.UncheckedStatements(); len(got) != 1 {
		t.Fatalf("shared leaf reported %d times, want 1", len(got))
	}
}

func TestUncheckedStatementsNil(t *testing.T) {
	var absent *ast.AST
	if got := absent.UncheckedStatements(); got != nil {
		t.Fatalf("nil AST returned %v", got)
	}
}

func TestUncheckedStatementsDeepNesting(t *testing.T) {
	var stmt ast.Statement = &ast.UtilityStatement{Kind: "WAITFOR", Pos: models.Location{Line: 1, Column: 1}}
	for i := 0; i < 50000; i++ {
		stmt = &ast.BlockStatement{Body: []ast.Statement{stmt}}
	}
	tree := &ast.AST{Statements: []ast.Statement{stmt}}
	if got := tree.UncheckedStatements(); len(got) != 1 {
		t.Fatalf("got %d, want 1", len(got))
	}
}
