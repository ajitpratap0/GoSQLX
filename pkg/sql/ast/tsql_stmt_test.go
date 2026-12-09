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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func TestTSQLDeepElseIf(t *testing.T) {
	const count = 5000
	stmt := &ast.IfStatement{}
	for i := 0; i < count; i++ {
		stmt.Branches = append(stmt.Branches, &ast.IfBranch{Condition: &ast.Identifier{Name: "x"}, Then: &ast.PrintStatement{Message: &ast.LiteralValue{Value: 1}}})
	}
	if got := strings.Count(stmt.SQL(), "IF x PRINT 1;"); got != count {
		t.Fatalf("rendered branches: %d", got)
	}
	for _, walk := range []bool{false, true} {
		branches := 0
		visit := func(n ast.Node) bool {
			if _, ok := n.(*ast.IfBranch); ok {
				branches++
			}
			return true
		}
		if walk {
			if err := ast.Walk(ast.Inspector(visit), stmt); err != nil {
				t.Fatal(err)
			}
		} else {
			ast.Inspect(stmt, visit)
		}
		if branches != count {
			t.Fatalf("visited branches: %d", branches)
		}
	}
	tree := &ast.AST{Statements: []ast.Statement{stmt}}
	if tree.HasOpaqueTSQL() {
		t.Fatal("typed deep chain is opaque")
	}
	stmt.Else = &ast.UtilityStatement{Kind: "SET", Text: "SET NOCOUNT ON"}
	if !tree.HasOpaqueTSQL() {
		t.Fatal("opaque leaf in deep chain missed")
	}
	ast.ReleaseStatements([]ast.Statement{stmt})
	ast.ReleaseStatements([]ast.Statement{stmt})
	if len(stmt.Branches) != 0 {
		t.Fatal("branches retained after release")
	}
}

func TestTSQLReleaseNestedSelects(t *testing.T) {
	cases := []struct {
		name string
		wrap func(*ast.SelectStatement) ast.Statement
	}{
		{"block", func(q *ast.SelectStatement) ast.Statement { return &ast.BlockStatement{Body: []ast.Statement{q}} }},
		{"if branch", func(q *ast.SelectStatement) ast.Statement {
			return &ast.IfStatement{Branches: []*ast.IfBranch{{Condition: &ast.Identifier{Name: "x"}, Then: q}}}
		}},
		{"cursor", func(q *ast.SelectStatement) ast.Statement {
			return &ast.DeclareStatement{Cursor: &ast.CursorDecl{Name: "c", Query: q}}
		}},
		{"set cursor", func(q *ast.SelectStatement) ast.Statement {
			return &ast.SetVariableStatement{Variable: "@c", Cursor: &ast.CursorDecl{Query: q}}
		}},
		{"try catch", func(q *ast.SelectStatement) ast.Statement { return &ast.TryCatchStatement{Catch: []ast.Statement{q}} }},
		{"while", func(q *ast.SelectStatement) ast.Statement { return &ast.WhileStatement{Body: q} }},
		{"routine", func(q *ast.SelectStatement) ast.Statement {
			return &ast.CreateRoutineStatement{Body: []ast.Statement{q}}
		}},
		{"exec expression", func(q *ast.SelectStatement) ast.Statement {
			return &ast.ExecStatement{Args: []*ast.ExecArg{{Value: &ast.SubqueryExpression{Subquery: q}}}}
		}},
		{"insert exec", func(q *ast.SelectStatement) ast.Statement {
			return &ast.InsertStatement{Extras: &ast.InsertDialectFields{Exec: &ast.ExecStatement{Dynamic: []ast.Expression{&ast.SubqueryExpression{Subquery: q}}}}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := &ast.SelectStatement{}
			q.Columns = []ast.Expression{&ast.Identifier{Name: "id"}}
			q.TableName = "t"
			stmt := tc.wrap(q)
			ast.ReleaseStatements([]ast.Statement{stmt})
			if len(q.Columns) != 0 || q.TableName != "" {
				t.Fatalf("nested SELECT not reset: %+v", q)
			}
			// A retained reference to the unpooled container must be safe to release again.
			ast.ReleaseStatements([]ast.Statement{stmt})
		})
	}
}

func TestHasOpaqueTSQL(t *testing.T) {
	opaque := func() ast.Statement { return &ast.UtilityStatement{Kind: "WAITFOR", Text: "WAITFOR (RECEIVE ...)"} }
	cases := []struct {
		name string
		stmt ast.Statement
		want bool
	}{
		{"top level utility", opaque(), false},
		{"typed leaf", &ast.PrintStatement{}, false},
		{"typed body", &ast.BlockStatement{Body: []ast.Statement{&ast.PrintStatement{}}}, false},
		{"block", &ast.BlockStatement{Body: []ast.Statement{opaque()}}, true},
		{"if", &ast.IfStatement{Branches: []*ast.IfBranch{{Then: opaque()}}}, true},
		{"else", &ast.IfStatement{Else: opaque()}, true},
		{"while", &ast.WhileStatement{Body: opaque()}, true},
		{"try", &ast.TryCatchStatement{Try: []ast.Statement{opaque()}}, true},
		{"catch", &ast.TryCatchStatement{Catch: []ast.Statement{opaque()}}, true},
		{"routine", &ast.CreateRoutineStatement{Body: []ast.Statement{&ast.BlockStatement{Body: []ast.Statement{opaque()}}}}, true},
		{"cursor query", &ast.DeclareStatement{Cursor: &ast.CursorDecl{Query: opaque()}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := &ast.AST{Statements: []ast.Statement{tc.stmt}}
			if got := tree.HasOpaqueTSQL(); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
	var absent *ast.AST
	if absent.HasOpaqueTSQL() {
		t.Fatal("nil AST is opaque")
	}
}

func TestStatementKindTSQL(t *testing.T) {
	cases := []struct {
		stmt ast.Statement
		want string
	}{
		{nil, ""}, {&ast.UtilityStatement{Kind: "CREATE PROCEDURE"}, "CREATE PROCEDURE"},
		{(*ast.IfStatement)(nil), ""}, {&ast.UtilityStatement{Kind: "custom"}, "custom"},
		{&ast.IfStatement{}, "IF"}, {&ast.WhileStatement{}, "WHILE"}, {&ast.BlockStatement{}, "BEGIN"}, {&ast.TryCatchStatement{}, "BEGIN TRY"},
		{&ast.DeclareStatement{}, "DECLARE"}, {&ast.SetVariableStatement{}, "SET"}, {&ast.ExecStatement{Keyword: "EXECUTE"}, "EXEC"},
		{&ast.PrintStatement{}, "PRINT"}, {&ast.ReturnStatement{}, "RETURN"}, {&ast.ThrowStatement{}, "THROW"}, {&ast.RaiserrorStatement{}, "RAISERROR"},
		{&ast.WaitForStatement{}, "WAITFOR"}, {&ast.CursorOpStatement{Op: "OPEN"}, "OPEN"}, {&ast.CursorOpStatement{Op: "FETCH"}, "FETCH"},
		{&ast.CursorOpStatement{Op: "CLOSE"}, "CLOSE"}, {&ast.CursorOpStatement{Op: "DEALLOCATE"}, "DEALLOCATE"},
		{&ast.CursorOpStatement{Op: "open"}, "OPEN"},
		{&ast.BreakStatement{}, "BREAK"}, {&ast.ContinueStatement{}, "CONTINUE"}, {&ast.GotoStatement{}, "GOTO"}, {&ast.LabelStatement{}, "LABEL"},
		{&ast.CreateRoutineStatement{Kind: "PROCEDURE", Keyword: "PROCEDURE", OrAlter: true}, "CREATE PROCEDURE"},
		{&ast.CreateRoutineStatement{Kind: "PROCEDURE", Keyword: "PROC"}, "CREATE PROC"},
		{&ast.CreateRoutineStatement{Kind: "FUNCTION", Alter: true}, "ALTER FUNCTION"},
		{&ast.SelectStatement{}, "SELECT"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			if got := ast.StatementKind(tc.stmt); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTSQLNilSQL(t *testing.T) {
	types := []interface{ SQL() string }{
		(*ast.BlockStatement)(nil), (*ast.TryCatchStatement)(nil), (*ast.IfStatement)(nil), (*ast.IfBranch)(nil), (*ast.WhileStatement)(nil),
		(*ast.DeclareStatement)(nil), (*ast.VariableDecl)(nil), (*ast.CursorDecl)(nil), (*ast.SetVariableStatement)(nil), (*ast.PrintStatement)(nil),
		(*ast.ReturnStatement)(nil), (*ast.ThrowStatement)(nil), (*ast.RaiserrorStatement)(nil), (*ast.WaitForStatement)(nil), (*ast.ExecStatement)(nil),
		(*ast.ExecArg)(nil), (*ast.CursorOpStatement)(nil), (*ast.BreakStatement)(nil), (*ast.ContinueStatement)(nil), (*ast.GotoStatement)(nil),
		(*ast.LabelStatement)(nil), (*ast.CreateRoutineStatement)(nil), (*ast.RoutineParam)(nil),
	}
	for _, node := range types {
		t.Run(reflect.TypeOf(node).String(), func(t *testing.T) {
			if got := node.SQL(); got != "" {
				t.Errorf("nil SQL = %q", got)
			}
		})
	}
}

func TestTSQLWalkStoredObjectNames(t *testing.T) {
	exec := &ast.ExecStatement{Module: ast.ObjectName{Name: "dbo.p"}}
	routine := &ast.CreateRoutineStatement{Name: ast.ObjectName{Name: "dbo.p"}}
	for _, tc := range []struct {
		name   string
		node   ast.Node
		stored *ast.ObjectName
	}{{"exec", exec, &exec.Module}, {"routine", routine, &routine.Name}} {
		t.Run(tc.name, func(t *testing.T) {
			visited := 0
			ast.Inspect(tc.node, func(n ast.Node) bool {
				if name, ok := n.(*ast.ObjectName); ok {
					visited++
					if name != tc.stored {
						t.Error("visitor reached a detached name copy")
					}
					name.Name = "dbo.renamed"
				}
				return true
			})
			if visited != 1 || tc.stored.Name != "dbo.renamed" {
				t.Error("stored object name was not visited and renamed")
			}
		})
	}
}

// TestTSQLRender_ReviewCases pins the rendering fixes from review: an ELSE
// never binds to an IF nested under WHILE, labels take no ';', an IF without
// branches renders nothing, and a trailing line comment never swallows ';'.
func TestTSQLRender_ReviewCases(t *testing.T) {
	id := func(n string) ast.Expression { return &ast.Identifier{Name: n} }
	printStmt := func(s string) ast.Statement {
		return &ast.PrintStatement{Message: &ast.LiteralValue{Value: s, Type: "STRING"}}
	}
	cases := []struct {
		name string
		stmt ast.Statement
		want string
	}{
		{
			"else after while ending in open if",
			&ast.IfStatement{
				Branches: []*ast.IfBranch{{Condition: id("a"), Then: &ast.WhileStatement{
					Condition: id("w"),
					Body:      &ast.IfStatement{Branches: []*ast.IfBranch{{Condition: id("b"), Then: printStmt("b")}}},
				}}},
				Else: printStmt("c"),
			},
			"IF a BEGIN WHILE w IF b PRINT 'b'; END; ELSE PRINT 'c';",
		},
		{
			"else after closed nested if needs no block",
			&ast.IfStatement{
				Branches: []*ast.IfBranch{{Condition: id("a"), Then: &ast.IfStatement{
					Branches: []*ast.IfBranch{{Condition: id("b"), Then: printStmt("b")}},
					Else:     printStmt("x"),
				}}},
				Else: printStmt("c"),
			},
			"IF a IF b PRINT 'b'; ELSE PRINT 'x'; ELSE PRINT 'c';",
		},
		{
			"label has no terminator",
			&ast.BlockStatement{Body: []ast.Statement{&ast.LabelStatement{Name: "l"}, printStmt("x")}},
			"BEGIN l: PRINT 'x'; END",
		},
		{
			"if without branches",
			&ast.IfStatement{Else: printStmt("c")},
			"",
		},
		{
			"opaque leaf ending in a line comment",
			&ast.BlockStatement{Body: []ast.Statement{&ast.UtilityStatement{Kind: "DBCC", Text: "DBCC CHECKDB -- nightly"}}},
			"BEGIN DBCC CHECKDB -- nightly\n; END",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, ok := tc.stmt.(interface{ SQL() string })
			if !ok {
				t.Fatalf("%T has no SQL method", tc.stmt)
			}
			if got := r.SQL(); got != tc.want {
				t.Fatalf("SQL()\n got: %q\nwant: %q", got, tc.want)
			}
		})
	}
}
