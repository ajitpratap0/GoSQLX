// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"reflect"
	"slices"
	"testing"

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
		{"if else", "IF @x = 1 SELECT 1 ELSE SELECT * FROM users WHERE 1 = 1", "IF", PatternTautology},
		{"else if", "IF @x = 1 SELECT 1 ELSE IF @x = 2 EXEC xp_cmdshell 'dir' ELSE SELECT 2", "IF", PatternOutOfBand},
		{"while block", "WHILE @x = 1 BEGIN SELECT 1; EXEC xp_cmdshell 'dir'; END", "WHILE", PatternOutOfBand},
		{"while external", "WHILE @x = 1 EXEC xp_cmdshell 'dir'", "WHILE", PatternOutOfBand},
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
			switch stmt := tree.Statements[0].(type) {
			case *ast.IfStatement:
				text = stmt.Text
			case *ast.WhileStatement:
				text = stmt.Text
			default:
				t.Fatalf("got %T, want typed %s", stmt, tt.kind)
			}
			if text == "" {
				t.Fatal("parsed conditional has empty source text")
			}
			verbatim := &ast.AST{Statements: []ast.Statement{&ast.UtilityStatement{Kind: tt.kind, Text: text}}}
			got := NewScanner().Scan(tree)
			want := NewScanner().Scan(verbatim)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("typed findings differ from verbatim form:\ntyped: %+v\nverbatim: %+v", got, want)
			}
			if !slices.Contains(findingPatterns(got), tt.want) {
				t.Fatalf("no %s finding in %+v", tt.want, got.Findings)
			}
			if ref := scanInspectReference(NewScanner(), tree); !reflect.DeepEqual(got, ref) {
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
