// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestTSQLTypedLeaves(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		want ast.Statement
	}{
		{"declare @Var int = 2", &ast.DeclareStatement{}},
		{"set @Var += 1", &ast.SetVariableStatement{}},
		{"print N'Hello ''World''' + @Var", &ast.PrintStatement{}},
		{"PRINT [Foo]", &ast.PrintStatement{}}, {"PRINT \"Foo\"", &ast.PrintStatement{}},
		{"DECLARE c CURSOR FOR SELECT [Foo] FROM [dbo].[T]", &ast.DeclareStatement{}},
		{"RETURN", &ast.ReturnStatement{}}, {"RETURN @Var + 1", &ast.ReturnStatement{}},
		{"THROW", &ast.ThrowStatement{}}, {"THROW 50001, N'failure', 1", &ast.ThrowStatement{}},
		{"RAISERROR(@msg, 16, 1)", &ast.RaiserrorStatement{}},
		{"raiserror(N'bad %s %d', 16, 1, @x, 3) with log, nowait, seterror", &ast.RaiserrorStatement{}},
		{"waitfor delay '00:00:01'", &ast.WaitForStatement{}}, {"WAITFOR TIME @t", &ast.WaitForStatement{}},
		{"exec dbo.proc @v", &ast.ExecStatement{}}, {"EXECUTE @p", &ast.ExecStatement{}},
	} {
		for _, wrapper := range []string{"%s", "BEGIN %s; END", "BEGIN TRY %s; END TRY BEGIN CATCH END CATCH", "BEGIN TRY END TRY BEGIN CATCH %s; END CATCH", "IF @ok = 1 %s", "WHILE @ok = 1 %s"} {
			sql := fmt.Sprintf(wrapper, tc.sql)
			t.Run(sql, func(t *testing.T) {
				tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
				if err != nil {
					t.Fatal(err)
				}
				defer ast.ReleaseAST(tree)
				if len(tree.Statements) != 1 {
					t.Fatalf("got %d statements", len(tree.Statements))
				}
				s := tree.Statements[0]
				switch v := s.(type) {
				case *ast.BlockStatement:
					s = v.Body[0]
				case *ast.TryCatchStatement:
					s = append(v.Try, v.Catch...)[0]
				case *ast.IfStatement:
					s = v.Branches[0].Then
				case *ast.WhileStatement:
					s = v.Body
				}
				if reflect.TypeOf(s) != reflect.TypeOf(tc.want) {
					t.Fatalf("got %T want %T", s, tc.want)
				}
				if tree.HasOpaqueTSQL() || len(tree.UncheckedStatements()) != 0 {
					t.Fatalf("opaque %v", tree.UncheckedStatements())
				}
				if got := ast.StatementKind(s); got != strings.ToUpper(strings.FieldsFunc(tc.sql, func(c rune) bool { return c == ' ' || c == '(' })[0]) {
					t.Fatalf("kind %q", got)
				}
			})
		}
	}
}

func TestTSQLLeafFallback(t *testing.T) {
	for _, sql := range []string{"PRINT 1 extra", "PRINT (1, 2) +", "RETURN 1 extra", "THROW 1, 'bad'", "RAISERROR('x', 1)", "RAISERROR('x',16,1) WITH bogus", "WAITFOR (RECEIVE 1)", "WAITFOR TIME @x extra", "DECLARE @x int extra", "EXEC dbo.p 1 extra", "PRINT " + strings.Repeat("(", MaxRecursionDepth) + "1" + strings.Repeat(")", MaxRecursionDepth)} {
		t.Run(sql, func(t *testing.T) {
			tree, err := ParseWithDialect("BEGIN "+sql+"; END", keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if !tree.HasOpaqueTSQL() || len(tree.UncheckedStatements()) != 1 {
				t.Fatalf("expected opaque fallback, got %s", tree.SQL())
			}
		})
	}
}
