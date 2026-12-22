// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func parseWith(t *testing.T, sql string, d keywords.SQLDialect, opts ...parser.ParserOption) *ast.AST {
	t.Helper()
	p := parser.GetParser()
	defer parser.PutParser(p)
	p.ApplyOptions(append([]parser.ParserOption{parser.WithDialect(string(d))}, opts...)...)
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(d)
	tokens, err := tkz.TokenizeString(sql)
	if err != nil {
		t.Fatalf("tokenize %q: %v", sql, err)
	}
	tree, err := p.ParseFromModelTokens(tokens)
	if err != nil {
		t.Fatalf("parse %q: %v", sql, err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	return tree
}

func firstFunction(t *testing.T, tree *ast.AST) *ast.FunctionCall {
	t.Helper()
	var fc *ast.FunctionCall
	ast.Inspect(tree, func(n ast.Node) bool {
		if f, ok := n.(*ast.FunctionCall); ok && fc == nil {
			fc = f
		}
		return true
	})
	if fc == nil {
		t.Fatal("no function call in the tree")
	}
	return fc
}

// TestFunctionNameQuote_WholeToken pins that a delimited function name whose
// text has dots is recorded as one token and written back as one token.
func TestFunctionNameQuote_WholeToken(t *testing.T) {
	cases := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		want    string
		style   rune
	}{
		{"pg select list", keywords.DialectPostgreSQL, `SELECT "a.b"(1)`, `SELECT "a.b"(1)`, '"'},
		{"bigquery three dots", keywords.DialectBigQuery, "SELECT `p.d.t.f`(1)", "SELECT `p.d.t.f`(1)", '`'},
		{"sqlserver brackets", keywords.DialectSQLServer, `SELECT [a.b](1)`, `SELECT [a.b](1)`, '['},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseWith(t, tc.sql, tc.dialect)
			fc := firstFunction(t, tree)
			if !fc.NameQuote.Whole() || !fc.NameQuote.Part(0) || fc.NameQuote.Style() != tc.style {
				t.Errorf("NameQuote = %b (style %q), want whole token, style %q", fc.NameQuote, fc.NameQuote.Style(), tc.style)
			}
			if _, lost := tree.LostNameDelimiter(); lost {
				t.Error("a recordable name was reported as a lost delimiter")
			}
			if got := tree.SQL(); got != tc.want {
				t.Errorf("SQL() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestFunctionNameQuote_Lost pins the names that cannot be recorded: a token
// with more dots than a NameDots holds.
func TestFunctionNameQuote_Lost(t *testing.T) {
	cases := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		lost    bool
		whole   bool
	}{
		{"four dots in one token", keywords.DialectBigQuery, "SELECT `p.d.t.x.f`(1)", false, false},
		{"nine dots in one token", keywords.DialectBigQuery, "SELECT `a.b.c.d.e.f.g.h.i.j`(1)", true, false},
		{"dotted last part after a schema", keywords.DialectPostgreSQL, `SELECT "Pkg"."a.b"(1)`, false, false},
		{"plain qualified", keywords.DialectPostgreSQL, `SELECT "Pkg"."F"(1)`, false, false},
		{"unquoted single", keywords.DialectPostgreSQL, `SELECT f(1)`, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseWith(t, tc.sql, tc.dialect)
			if _, lost := tree.LostNameDelimiter(); lost != tc.lost {
				t.Errorf("lost = %v, want %v", lost, tc.lost)
			}
			if got := firstFunction(t, tree).NameQuote.Whole(); got != tc.whole {
				t.Errorf("Whole = %v, want %v", got, tc.whole)
			}
		})
	}
}

// TestFunctionNameQuote_StableMarks pins that fingerprint parsing does not
// learn the whole-token mark, so stored fingerprints keep their value.
func TestFunctionNameQuote_StableMarks(t *testing.T) {
	tree := parseWith(t, `SELECT "a.b"(1)`, keywords.DialectPostgreSQL, parser.WithStableNameMarks())
	if fc := firstFunction(t, tree); fc.NameQuote.Whole() {
		t.Errorf("stable marks recorded a whole-token mark: %b", fc.NameQuote)
	}
}

// TestCallStatement_NameQuote pins what the parser records for CALL names.
func TestCallStatement_NameQuote(t *testing.T) {
	cases := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		want    string
		parts   []int // parts expected marked (0 = last)
	}{
		{"oracle mixed case", keywords.DialectOracle, `CALL "Pkg"."Fn"(1)`, `CALL "Pkg"."Fn"(1)`, []int{0, 1}},
		{"oracle bare", keywords.DialectOracle, `CALL pkg.fn(1)`, `CALL pkg.fn(1)`, nil},
		{"mysql space", keywords.DialectMySQL, "CALL `my proc`", "CALL `my proc`", []int{0}},
		{"postgres only last part", keywords.DialectPostgreSQL, `CALL s."Fn"()`, `CALL s."Fn"()`, []int{0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseWith(t, tc.sql, tc.dialect)
			if len(tree.Statements) != 1 {
				t.Fatalf("%d statements, want 1", len(tree.Statements))
			}
			call, ok := tree.Statements[0].(*ast.CallStatement)
			if !ok {
				t.Fatalf("statement is %T, want *ast.CallStatement", tree.Statements[0])
			}
			for i := 0; i < 5; i++ {
				want := false
				for _, p := range tc.parts {
					want = want || p == i
				}
				if call.NameQuote.Part(i) != want {
					t.Errorf("part %d marked = %v, want %v (NameQuote %b)", i, call.NameQuote.Part(i), want, call.NameQuote)
				}
			}
			if got := call.SQL(); got != tc.want {
				t.Errorf("SQL() = %q, want %q", got, tc.want)
			}
		})
	}
}
