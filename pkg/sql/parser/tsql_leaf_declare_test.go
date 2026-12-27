// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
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

func TestTSQLDeclareSingleOwnership(t *testing.T) {
	const sql = "DECLARE @x AS nvarchar(10) = N'a''b'"
	p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
	defer p.Release()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(keywords.DialectSQLServer)
	parse := func() *ast.DeclareStatement {
		t.Helper()
		toks, err := tkz.TokenizeString(sql)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := p.ParseFromModelTokens(toks)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ast.ReleaseAST(tree) })
		s, ok := tree.Statements[0].(*ast.DeclareStatement)
		if !ok || len(s.Vars) != 1 || cap(s.Vars) != 1 || s.Vars[0] == nil {
			t.Fatalf("unexpected declaration: %#v", tree.Statements[0])
		}
		return s
	}
	first, second := parse(), parse()
	if first == second || first.Vars[0] == second.Vars[0] || &first.Vars[0] == &second.Vars[0] {
		t.Fatal("declarations share mutable storage across parses")
	}
	first.Vars[0].Name = "@changed"
	first.Vars[0] = nil
	v := second.Vars[0]
	if v.Pos.Column != 9 || v.DataType != "AS nvarchar(10)" || second.Text != sql || second.SQL() != sql {
		t.Fatalf("second declaration changed: %#v, SQL %q", second, second.SQL())
	}
}

func TestTSQLDeclareSingleAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts require a non-race build")
	}
	// A cursor variable needs no type rendering or default expression, so
	// this measures just the declaration, variable and single pointer slot.
	p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
	defer p.Release()
	p.tokens = preprocessTokens(sqlServerTokens(t, "DECLARE @cur CURSOR"))
	var s *ast.DeclareStatement
	n := testing.AllocsPerRun(100, func() {
		p.seek(0)
		s = p.parseTSQLDeclareLeaf()
	})
	if s == nil || len(s.Vars) != 1 || !s.Vars[0].IsCursor {
		t.Fatalf("unexpected cursor variable: %#v", s)
	}
	if n > 1 {
		t.Fatalf("single DECLARE allocated %g times, want at most 1", n)
	}
}
