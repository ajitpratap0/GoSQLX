// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// A typed SQL Server IF or WHILE (#861 S3) is refused across dialects as the
// verbatim procedural statement it was parsed to before: the refusal names
// IF or WHILE at the statement, ahead of anything inside it such as an engine
// variable, top level or in a block.
func TestTSQLControlFlowRefusedAsWritten(t *testing.T) {
	cases := []struct {
		sql, name string
		pos       models.Location
	}{
		{"IF @i > 0 SELECT 1 ELSE SELECT 0", "IF (procedural body kept as written)", models.Location{Line: 1, Column: 1}},
		{"IF 1 = 1 SELECT 1", "IF (procedural body kept as written)", models.Location{Line: 1, Column: 1}},
		{"WHILE @i < 10 BEGIN SET @i += 1; END", "WHILE (procedural body kept as written)", models.Location{Line: 1, Column: 1}},
		{"BEGIN SELECT 1;\nIF EXISTS (SELECT 1 FROM t) DROP TABLE t; END", "IF (procedural body kept as written)", models.Location{Line: 2, Column: 1}},
		{"BEGIN TRY SELECT 1; END TRY BEGIN CATCH\nWHILE 1 = 1 BREAK; END CATCH", "WHILE (procedural body kept as written)", models.Location{Line: 2, Column: 1}},
	}
	for _, to := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectOracle} {
		for _, c := range cases {
			uc := wantRefusal(t, c.sql, keywords.DialectSQLServer, to, c.name)
			if uc != nil && uc.Pos != c.pos {
				t.Errorf("%s %q: refusal at %v, want %v", to, c.sql, uc.Pos, c.pos)
			}
		}
	}
}

// Same-dialect transpiling renders the typed statement, as formatting does.
func TestTSQLControlFlowSameDialectTyped(t *testing.T) {
	out, err := Transpile("IF @x = 1 BEGIN SELECT 1 END ELSE SELECT 2", keywords.DialectSQLServer, keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	if want := "IF @x = 1 BEGIN SELECT 1; END ELSE SELECT 2"; out != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

// opaqueTSQLControlFlow puts back exactly the typed statements it replaced,
// so the tree is released whole.
func TestOpaqueTSQLControlFlowRestores(t *testing.T) {
	tree, err := parser.ParseWithDialect("IF 1 = 1 SELECT 1; BEGIN WHILE 1 = 1 BREAK; END", keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	ifStmt, ok := tree.Statements[0].(*ast.IfStatement)
	if !ok {
		t.Fatalf("statement 0 is %T, want *ast.IfStatement", tree.Statements[0])
	}
	block, ok := tree.Statements[1].(*ast.BlockStatement)
	if !ok {
		t.Fatalf("statement 1 is %T, want *ast.BlockStatement", tree.Statements[1])
	}
	while, ok := block.Body[0].(*ast.WhileStatement)
	if !ok {
		t.Fatalf("block body is %T, want *ast.WhileStatement", block.Body[0])
	}
	restore := opaqueTSQLControlFlow(tree.Statements)
	for _, s := range []ast.Statement{tree.Statements[0], block.Body[0]} {
		u, ok := s.(*ast.UtilityStatement)
		if !ok {
			t.Fatalf("replaced statement is %T, want *ast.UtilityStatement", s)
		}
		if u.Text == "" || (u.Kind != "IF" && u.Kind != "WHILE") {
			t.Errorf("replaced statement %+v, want kind IF or WHILE with its text", u)
		}
	}
	restore()
	if tree.Statements[0] != ast.Statement(ifStmt) || block.Body[0] != ast.Statement(while) {
		t.Errorf("restore did not put back the typed statements")
	}
}

// A script with no IF or WHILE pays no allocation for the replacement.
func TestOpaqueTSQLControlFlowNoAllocations(t *testing.T) {
	tree, err := parser.ParseWithDialect("SELECT 1; BEGIN SELECT 2; END", keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if n := testing.AllocsPerRun(100, func() { opaqueTSQLControlFlow(tree.Statements)() }); n != 0 {
		t.Errorf("got %v allocations, want 0", n)
	}
}

// Across dialects, compare against the original representations and keep
// successful translations byte-for-byte even when the typed SQL differs.
func TestTSQLLeafTranspile(t *testing.T) {
	d := keywords.DialectSQLServer
	for _, tc := range []struct{ sql, typed string }{
		{"EXECUTE dbo.p", "EXECUTE dbo.p"},
		{"SET @i=1", "SET @i = 1"},
		{"print @i+1", "PRINT @i + 1"},
		{"declare @n int=1", "DECLARE @n int = 1"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			out, err := Transpile(tc.sql, d, d)
			if err != nil || out != tc.typed {
				t.Fatalf("same dialect got %q (%v), want %q", out, err, tc.typed)
			}
			tree, err := parser.ParseWithDialect(tc.sql, d)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			orig := tree.Statements[0]
			restore := opaqueTSQLControlFlow(tree.Statements)
			switch v := tree.Statements[0].(type) {
			case *ast.SetStatement:
				if v.Name != "@i" || v.Text != tc.sql {
					t.Fatalf("incorrect SET restoration: %#v", v)
				}
			case *ast.UtilityStatement:
				if v.Kind != ast.StatementKind(orig) || v.Text != tc.sql {
					t.Fatalf("incorrect restoration: %#v", v)
				}
			default:
				t.Fatalf("unreplaced %T", orig)
			}
			restore()
			if tree.Statements[0] != orig {
				t.Fatal("typed leaf was not restored for release")
			}
		})
	}
	if out, err := Transpile("EXECUTE dbo.p", d, keywords.DialectPostgreSQL); err != nil || out != "EXECUTE dbo.p" {
		t.Fatalf("EXECUTE got %q (%v)", out, err)
	}
	wantRefusal(t, "DECLARE @n int", d, keywords.DialectPostgreSQL, "DECLARE (procedural body kept as written)")
}

func TestTSQLTriggerLeafRetarget(t *testing.T) {
	for _, sql := range []string{
		"CREATE TRIGGER tr ON dbo.t AFTER INSERT AS BEGIN print 1+1; END",
		"CREATE TRIGGER tr ON dbo.t AFTER INSERT AS IF 1 = 1 print 1+1",
		"CREATE TRIGGER tr ON dbo.t AFTER INSERT AS WHILE 1 = 1 print 1+1",
	} {
		out, err := Transpile(sql, keywords.DialectSQLServer, keywords.DialectGeneric)
		if err != nil || out != sql {
			t.Errorf("retarget %q = %q (%v)", sql, out, err)
		}
	}
}
