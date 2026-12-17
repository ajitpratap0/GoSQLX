// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestGrammarGaps_SourceSpellingsRecorded checks the marks the parser
// records for the #1048 grammar so that formatting writes it as written:
// each statement renders back unchanged, and the mark is on the tree.
func TestGrammarGaps_SourceSpellingsRecorded(t *testing.T) {
	tests := []struct {
		name    string
		d       keywords.SQLDialect
		sql     string
		checked func(t *testing.T, s ast.Statement)
	}{
		{"xmlattributes bare alias", keywords.DialectOracle, `SELECT XMLELEMENT(foo, XMLATTRIBUTES(a b)) FROM dual`, func(t *testing.T, s ast.Statement) {
			found := false
			ast.Inspect(s, func(n ast.Node) bool {
				if a, ok := n.(*ast.AliasedExpression); ok && a.Alias == "b" {
					found = a.AliasBare
				}
				return true
			})
			if !found {
				t.Error("XMLATTRIBUTES alias not marked AliasBare")
			}
		}},
		{"apply bare", keywords.DialectClickHouse, `SELECT * APPLY toString APPLY (length) FROM t`, func(t *testing.T, s ast.Statement) {
			sel, ok := s.(*ast.SelectStatement)
			if !ok {
				t.Fatalf("got %T", s)
			}
			star, ok := sel.Columns[0].(*ast.StarExpression)
			if !ok {
				t.Fatalf("got %T", sel.Columns[0])
			}
			if star.ApplyBare != 1 {
				t.Errorf("ApplyBare = %b, want 1", star.ApplyBare)
			}
		}},
		{"for system_time after alias", keywords.DialectBigQuery, `SELECT * FROM t x FOR SYSTEM_TIME AS OF TIMESTAMP '2024-01-01'`, func(t *testing.T, s ast.Statement) {
			sel, ok := s.(*ast.SelectStatement)
			if !ok {
				t.Fatalf("got %T", s)
			}
			if st := sel.From[0].ForSystemTime; st == nil || !st.AfterAlias {
				t.Errorf("ForSystemTime = %+v, want AfterAlias", st)
			}
		}},
		{"introduced adjacent strings", keywords.DialectMySQL, `SELECT _binary'a' 'b'`, func(t *testing.T, s ast.Statement) {
			sel, ok := s.(*ast.SelectStatement)
			if !ok {
				t.Fatalf("got %T", s)
			}
			lit, ok := sel.Columns[0].(*ast.LiteralValue)
			if !ok {
				t.Fatalf("got %T", sel.Columns[0])
			}
			x := lit.DialectExtras()
			if lit.Value != "ab" || x.Prefix != "_binary" || x.Pieces == nil || len(x.Pieces.Texts) != 2 {
				t.Errorf("literal %q extras %+v, want 'ab' from two pieces with _binary", lit.Value, x)
			}
		}},
		{"dashed name bare", keywords.DialectBigQuery, `SELECT * FROM my-project.d.t`, func(t *testing.T, s ast.Statement) {
			sel, ok := s.(*ast.SelectStatement)
			if !ok {
				t.Fatalf("got %T", s)
			}
			if q := sel.From[0].NameQuote; !q.BareHash() || q.Part(0) {
				t.Errorf("NameQuote = %08b, want the bare mark and no delimited part", q)
			}
		}},
		{"raw bytes br", keywords.DialectBigQuery, `SELECT br'a\d'`, nil},
		{"select as struct", keywords.DialectBigQuery, `SELECT AS STRUCT 1 AS a`, func(t *testing.T, s ast.Statement) {
			sel, ok := s.(*ast.SelectStatement)
			if !ok {
				t.Fatalf("got %T", s)
			}
			if sel.Extras == nil || sel.Extras.SelectAs != ast.SelectAsStruct {
				t.Errorf("SelectAs not recorded: %+v", sel.Extras)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tt.sql, tt.d)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			if got := tree.SQL(); got != tt.sql {
				t.Errorf("SQL() = %q, want %q", got, tt.sql)
			}
			if tt.checked != nil {
				tt.checked(t, tree.Statements[0])
			}
		})
	}
}

// TestSelectShape_Text covers the SELECT AS STRUCT / VALUE shape type.
func TestSelectShape_Text(t *testing.T) {
	for _, tc := range []struct {
		word  string
		shape ast.SelectShape
		text  string
	}{{"struct", ast.SelectAsStruct, "AS STRUCT"}, {"VALUE", ast.SelectAsValue, "AS VALUE"}, {"other", ast.SelectAsNone, ""}} {
		s := ast.SelectShapeOf(tc.word)
		if s != tc.shape || ast.SelectAsText(s) != tc.text {
			t.Errorf("%s: shape %d text %q", tc.word, s, ast.SelectAsText(s))
		}
		b, err := s.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var back ast.SelectShape
		if err := back.UnmarshalText(b); err != nil || back != s {
			t.Errorf("%s: text %q decodes to %d", tc.word, b, back)
		}
	}
}
