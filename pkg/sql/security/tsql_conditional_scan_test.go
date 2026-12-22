// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"reflect"
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestScanTSQLConditionalsMatchVerbatimForm(t *testing.T) {
	tests := []struct {
		name string
		sql  string
		kind string
		want PatternType
	}{
		// Main reports no STACKED_QUERY inside a BEGIN ... END body, verbatim
		// or typed; a block body is still scanned for other patterns.
		{"if block", "IF @x = 1 BEGIN SELECT 1; EXEC xp_cmdshell 'dir'; END", "IF", PatternOutOfBand},
		{"if block statements", "IF @x = 1 BEGIN SELECT 1; DROP TABLE users; END", "IF", ""},
		{"if else", "IF @x = 1 SELECT 1 ELSE SELECT * FROM users WHERE 1 = 1", "IF", PatternTautology},
		{"else if", "IF @x = 1 SELECT 1 ELSE IF @x = 2 EXEC xp_cmdshell 'dir' ELSE SELECT 2", "IF", PatternOutOfBand},
		{"while block", "WHILE @x = 1 BEGIN SELECT 1; EXEC xp_cmdshell 'dir'; END", "WHILE", PatternOutOfBand},
		{"while block statements", "WHILE @x = 1 BEGIN SELECT 1; DROP TABLE users; END", "WHILE", ""},
		{"while external", "WHILE @x = 1 EXEC xp_cmdshell 'dir'", "WHILE", PatternOutOfBand},
		{"if source position", "\n\n IF @x = 1 EXEC xp_cmdshell 'dir' ELSE SELECT 1", "IF", PatternOutOfBand},
		{"while source position", "\n\n WHILE @x = 1 EXEC xp_cmdshell 'dir'", "WHILE", PatternOutOfBand},
		{"nested", "IF @x = 1 WHILE @y = 1 BEGIN SELECT * FROM users WHERE 1 = 1; END ELSE SELECT 2", "IF", PatternTautology},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tt.sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("got %d statements, want one conditional", len(tree.Statements))
			}
			if kind := ast.StatementKind(tree.Statements[0]); kind != tt.kind {
				t.Fatalf("statement kind = %q, want %q", kind, tt.kind)
			}
			var text string
			var pos models.Location
			switch stmt := tree.Statements[0].(type) {
			case *ast.IfStatement:
				text, pos = stmt.Text, stmt.Pos
			case *ast.WhileStatement:
				text, pos = stmt.Text, stmt.Pos
			default:
				t.Fatalf("got %T, want typed %s", stmt, tt.kind)
			}
			if text == "" {
				t.Fatal("parsed conditional has empty source text")
			}
			verbatim := &ast.AST{Statements: []ast.Statement{&ast.UtilityStatement{Kind: tt.kind, Text: text, Pos: pos}}}
			got := NewScanner().Scan(tree)
			want := NewScanner().Scan(verbatim)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("typed findings differ from verbatim form:\ntyped: %+v\nverbatim: %+v", got, want)
			}
			if tt.want == "" && got.TotalCount != 0 {
				t.Fatalf("block statements produced findings: %+v", got.Findings)
			}
			if tt.want != "" && !slices.Contains(findingPatterns(got), tt.want) {
				t.Fatalf("no %s finding in %+v", tt.want, got.Findings)
			}
			// The reference walker intentionally omits source coordinates.
			// Typed-versus-verbatim equality above checks coordinates directly.
			withoutPositions := func(r *ScanResult) *ScanResult {
				normalized := *r
				normalized.Findings = append([]Finding(nil), r.Findings...)
				for i := range normalized.Findings {
					normalized.Findings[i].Line, normalized.Findings[i].Column = 0, 0
				}
				return &normalized
			}
			if ref := scanInspectReference(NewScanner(), tree); !reflect.DeepEqual(withoutPositions(got), withoutPositions(ref)) {
				t.Fatalf("walker findings differ from reference:\nwalker: %+v\nreference: %+v", got, ref)
			}
		})
	}
}

func TestScanTSQLConditionalTextControlsTraversal(t *testing.T) {
	for _, kind := range []string{"IF", "WHILE"} {
		for _, text := range []string{"", "SELECT 1"} {
			t.Run(kind+"/text="+text, func(t *testing.T) {
				body := &ast.UtilityStatement{Kind: "EXEC", Text: "EXEC xp_cmdshell 'dir'"}
				var stmt ast.Statement
				if kind == "IF" {
					stmt = &ast.IfStatement{Text: text, Branches: []*ast.IfBranch{{Then: body}}}
				} else {
					stmt = &ast.WhileStatement{Text: text, Body: body}
				}
				tree := &ast.AST{Statements: []ast.Statement{stmt}}
				defer ast.ReleaseAST(tree)
				got := NewScanner().Scan(tree)
				wantExternal := text == ""
				if found := slices.Contains(findingPatterns(got), PatternOutOfBand); found != wantExternal {
					t.Fatalf("external finding = %v, want %v; findings: %+v", found, wantExternal, got.Findings)
				}
				if ref := scanInspectReference(NewScanner(), tree); !reflect.DeepEqual(got, ref) {
					t.Fatalf("walker findings differ from reference:\nwalker: %+v\nreference: %+v", got, ref)
				}
			})
		}
	}
}

// Changing a parsed statement makes its source text stale: the scan then reads
// the changed tree, however deep the change and whichever T-SQL statement
// encloses it. Setting the change back makes the text current again.
func TestScanTSQLStatementsSeesMutations(t *testing.T) {
	const tautology = "SELECT * FROM users WHERE 1 = 1"
	for _, sql := range []string{
		"IF @x = 1 SELECT 1",
		"IF @x = 1 SELECT 2 ELSE SELECT 1",
		"IF @x = 1 SELECT 2 ELSE IF @x = 2 BEGIN SELECT 1 END",
		"WHILE @x = 1 SELECT 1",
		"WHILE @x = 1 BEGIN IF @y = 1 SELECT 1 END",
		"BEGIN SELECT 1; END",
		"BEGIN IF @x = 1 WHILE @y = 1 SELECT 1; END",
		"BEGIN TRY IF @x = 1 SELECT 1 END TRY BEGIN CATCH PRINT 'x' END CATCH",
	} {
		t.Run(sql, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			bad, err := parser.ParseWithDialect(tautology, keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(bad)
			source, ok := bad.Statements[0].(*ast.SelectStatement)
			if !ok {
				t.Fatalf("got %T", bad.Statements[0])
			}
			var target *ast.SelectStatement
			ast.Inspect(tree, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectStatement); ok && sel.TokenLiteral() == "SELECT" && sel.SQL() == "SELECT 1" {
					target = sel
				}
				return true
			})
			if target == nil {
				t.Fatal("no SELECT 1 in the typed tree")
			}
			scan := func() *ScanResult { return NewScanner().Scan(tree) }
			if got := scan(); got.TotalCount != 0 {
				t.Fatalf("unchanged tree: %+v", got.Findings)
			}
			target.From, target.Where = source.From, source.Where
			if got := scan(); !slices.Contains(findingPatterns(got), PatternTautology) {
				t.Errorf("changed tree: no %s finding in %+v", PatternTautology, got.Findings)
			}
			target.From, target.Where = nil, nil
			if got := scan(); got.TotalCount != 0 {
				t.Errorf("restored tree: %+v", got.Findings)
			}
		})
	}
}
