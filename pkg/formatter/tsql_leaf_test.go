// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// Positions and retained verbatim text change with layout and keyword case.
// Compare all other fields, including the statement terminator marks.
func leafFormatTree(t *testing.T, sql string) *ast.AST {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	clearDialectConstructLocations(reflect.ValueOf(tree.Statements))
	var visit func(ast.Node)
	visit = func(n ast.Node) {
		// A placeholder carries its location in private literal metadata.
		if lit, ok := n.(*ast.LiteralValue); ok && lit.Type == "placeholder" {
			*lit = ast.LiteralValue{Type: lit.Type, Value: lit.Value}
		}
		if s, ok := n.(ast.Statement); ok {
			field := reflect.ValueOf(s).Elem().FieldByName("Text")
			if field.IsValid() && field.CanSet() {
				field.SetZero()
			}
		}
		for _, kid := range n.Children() {
			if kid != nil {
				visit(kid)
			}
		}
	}
	visit(tree)
	return tree
}

func TestTSQLLeafFormatting(t *testing.T) {
	for _, tc := range []struct{ sql, compact string }{
		{"declare @Mixed nVarChar(30)=N'A''b'", "DECLARE @Mixed nVarChar(30) = N'A''b'"},
		{"set @Mixed+=1", "SET @Mixed += 1"},
		{"print N'world'+@X", "PRINT N'world' + @X"},
		{"EXECUTE @R=[dbo].[run] @Arg=@X OUTPUT", "EXECUTE @R = [dbo].[run] @Arg = @X OUTPUT"},
		{"exec (N'select '+@x) at [MyServer]", "EXEC (N'select ' + @x) AT [MyServer]"},
		{"return @X+2", "RETURN @X + 2"},
		{"throw 50000,N'Text',1", "THROW 50000, N'Text', 1"},
		{"raiserror(N'value %d',16,1,@x) with nowait", "RAISERROR (N'value %d', 16, 1, @x) WITH NOWAIT"},
		{"waitfor time @Start", "WAITFOR TIME @Start"},
		{"BEGIN print 1; print 2 END", "BEGIN PRINT 1; PRINT 2 END"},
		{"IF @v = 1 print 1; ELSE return 0", "IF @v = 1 PRINT 1; ELSE RETURN 0"},
		{"WHILE @v < 2 set @v+=1", "WHILE @v < 2 SET @v += 1"},
		{"BEGIN TRY print 1 END TRY BEGIN CATCH throw; END CATCH", "BEGIN TRY PRINT 1 END TRY BEGIN CATCH THROW; END CATCH"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			original := leafFormatTree(t, tc.sql)
			if got := original.SQL(); got != tc.compact {
				t.Errorf("SQL() = %q, want %q", got, tc.compact)
			}
			format := func(sql string) string {
				out, err := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), keywords.DialectSQLServer)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			out := format(tc.sql)
			if again := format(out); out != again {
				t.Errorf("unstable %q => %q", out, again)
			}
			if round := leafFormatTree(t, out); !reflect.DeepEqual(original.Statements, round.Statements) {
				t.Errorf("tree changed after formatting %q", out)
			}
		})
	}
}

func TestTSQLLeafComments(t *testing.T) {
	for _, sql := range []string{
		"PRINT /*first*/ 1; PRINT /*second*/ 2",
		"BEGIN SET @a /*first*/ = 1; EXEC dbo.p /*second*/ @a; END",
		"IF @a = 1 PRINT /*first*/ N'one'; ELSE PRINT /*second*/ N'two'",
		"DECLARE @i int --first\n = 1; PRINT /*second*/ @i",
	} {
		out, err := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), keywords.DialectSQLServer)
		if err != nil {
			t.Fatal(err)
		}
		left, right, ok := strings.Cut(out, ";")
		if !ok || strings.Count(out, "first") != 1 || strings.Count(out, "second") != 1 || !strings.Contains(left, "first") || !strings.Contains(right, "second") {
			t.Errorf("comment crossed statement boundary: %q", out)
		}
		again, err := gosqlx.FormatWithDialect(out, gosqlx.DefaultFormatOptions(), keywords.DialectSQLServer)
		if err != nil || again != out {
			t.Errorf("comment formatting %q => %q (%v)", out, again, err)
		}
	}
}

func TestTSQLLeafFallbackPreservesDelimiters(t *testing.T) {
	for _, sql := range []string{"EXEC [a.b].c", "PRINT [a.b].c", "SET @x = [a.b].c"} {
		t.Run(sql, func(t *testing.T) {
			out, err := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), keywords.DialectSQLServer)
			if err != nil || out != sql {
				t.Errorf("fallback rendered %q (%v)", out, err)
			}
		})
	}
}
