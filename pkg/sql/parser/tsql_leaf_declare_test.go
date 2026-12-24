// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestTSQLDeclareSetLeaves(t *testing.T) {
	for _, sql := range []string{
		"DECLARE @x nvarchar(max)", "DECLARE @x [dbo].[MyType]", "DECLARE @x int", "DECLARE @x AS int = 1", "DECLARE @x decimal(10, 2) = 1, @y nvarchar(10) = N'v'",
		"DECLARE @t TABLE (id int PRIMARY KEY, val varchar(20))", "DECLARE @cur CURSOR",
		"DECLARE c CURSOR LOCAL STATIC READ_ONLY FOR SELECT id FROM t", "DECLARE c CURSOR FOR SELECT id FROM t", "DECLARE c INSENSITIVE SCROLL CURSOR FOR SELECT id FROM t", "DECLARE c CURSOR LOCAL FAST_FORWARD FOR SELECT id FROM t",
		"DECLARE [my cursor] CURSOR FOR SELECT id FROM t", "DECLARE @x int /*retain*/ = 1",
		"DECLARE c CURSOR FOR SELECT id FROM t FOR UPDATE OF id", "DECLARE c INSENSITIVE CURSOR FOR SELECT id FROM t FOR READ_ONLY",
		"SET @x = 1", "SET @x += 1", "SET @x -= 1", "SET @x *= 1", "SET @x /= 1", "SET @x %= 1", "SET @x &= 1", "SET @x |= 1", "SET @x ^= 1",
		"SET @cur = CURSOR LOCAL FAST_FORWARD FOR SELECT id FROM t", "SET @cur = CURSOR FOR SELECT id FROM t FOR READ ONLY",
	} {
		for _, wrap := range []string{"%s", "BEGIN %s; END", "BEGIN TRY %s; END TRY BEGIN CATCH END CATCH", "IF 1 = 1 %s", "WHILE 1 = 1 %s"} {
			t.Run(fmt.Sprintf(wrap, sql), func(t *testing.T) {
				tree, err := ParseWithDialect(fmt.Sprintf(wrap, sql), keywords.DialectSQLServer)
				if err != nil {
					t.Fatal(err)
				}
				defer ast.ReleaseAST(tree)
				var leaf ast.Node
				var visit func(ast.Node)
				visit = func(n ast.Node) {
					switch n.(type) {
					case *ast.DeclareStatement, *ast.SetVariableStatement:
						leaf = n
					}
					for _, child := range n.Children() {
						if child != nil {
							visit(child)
						}
					}
				}
				visit(tree)
				if leaf == nil {
					t.Fatalf("typed leaf missing from %T", tree.Statements[0])
				}
				rendered := utilSQLOf(t, tree.Statements[0])
				again, err := ParseWithDialect(rendered, keywords.DialectSQLServer)
				if err != nil {
					t.Fatal(err)
				}
				defer ast.ReleaseAST(again)
				if len(again.Statements) != 1 || fmt.Sprintf("%T", again.Statements[0]) != fmt.Sprintf("%T", tree.Statements[0]) {
					t.Fatalf("roundtrip changed leaf for %q", rendered)
				}
				if got := utilSQLOf(t, again.Statements[0]); got != rendered {
					t.Fatalf("unstable %q -> %q", rendered, got)
				}
			})
		}
	}
}

func TestTSQLDeclareSetFallbacks(t *testing.T) {
	for _, sql := range []string{
		"DECLARE @x", "DECLARE @cur CURSOR = 1", "DECLARE @x AS CURSOR", "DECLARE @t AS TABLE (id int)",
		"SET NOCOUNT ON", "SET @cur += CURSOR FOR SELECT 1", "SET @x.m = 1",
		"DECLARE c CURSOR FOR SELECT id FROM t ORDER BY id OFFSET 1 ROWS FETCH NEXT 2 ROWS ONLY",
		"DECLARE c SCROLL CURSOR FOR SELECT id FROM t", "DECLARE c CURSOR FOR SELECT id FROM t FOR READ ONLY",
		"DECLARE @@x int", "DECLARE '@x' int",
	} {
		t.Run(sql, func(t *testing.T) {
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("%d statements", len(tree.Statements))
			}
			if strings.HasPrefix(sql, "SET ") {
				if _, ok := tree.Statements[0].(*ast.SetStatement); !ok {
					t.Fatalf("got %T", tree.Statements[0])
				}
			} else if _, ok := tree.Statements[0].(*ast.UtilityStatement); !ok {
				t.Fatalf("got %T", tree.Statements[0])
			}
		})
	}
	for _, dialect := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectGeneric} {
		tree, err := ParseWithDialect("DECLARE @x int", dialect)
		if err != nil {
			continue
		}
		if strings.Contains(fmt.Sprintf("%T", tree.Statements[0]), "DeclareStatement") {
			t.Errorf("typed leaf in %s", dialect)
		}
		ast.ReleaseAST(tree)
	}
}
