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

// TestLostNameDelimiters pins which names the parser reports as having
// delimiters that NameQuote and NameDots cannot record. Every such statement still parses.
func TestLostNameDelimiters(t *testing.T) {
	cases := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		lost    bool
	}{
		{"plain name", keywords.DialectPostgreSQL, `SELECT a FROM t`, false},
		{"five parts with a quoted first part", keywords.DialectPostgreSQL, `SELECT "Srv".db.s.t.c FROM x`, false},
		{"bigquery path as one token", keywords.DialectBigQuery, "SELECT a FROM `p.d.t`", false},
		{"bigquery path with three dots", keywords.DialectBigQuery, "SELECT a FROM `p.d.t.x`", false},
		{"bigquery path with four dots", keywords.DialectBigQuery, "SELECT a FROM `p.d.t.x.y`", false},
		{"nine dots in one token", keywords.DialectBigQuery, "SELECT a FROM `a.b.c.d.e.f.g.h.i.j`", true},
		{"bigquery path followed by a part", keywords.DialectBigQuery, "SELECT a FROM `p.d`.t", false},
		{"part with a dot after a part", keywords.DialectPostgreSQL, `SELECT a FROM s."a.b"`, false},
		{"part with a dot before a part", keywords.DialectPostgreSQL, `SELECT a FROM "a.b".c`, false},
		{"insert target", keywords.DialectPostgreSQL, `INSERT INTO s."a.b" (c) VALUES (1)`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tc.sql, tc.dialect)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.sql, err)
			}
			defer ast.ReleaseAST(tree)
			loc, got := tree.LostNameDelimiter()
			if got != tc.lost {
				t.Errorf("%q: lost delimiters = %v (%v), want %v", tc.sql, got, loc, tc.lost)
			}
		})
	}
}

// Stable fingerprints were stored before targets recorded dots inside a part.
func TestStableTargetNameMarks(t *testing.T) {
	const sql = `DELETE FROM s."a.b"`
	for _, stable := range []bool{false, true} {
		var opts []parser.ParserOption
		if stable {
			opts = append(opts, parser.WithStableNameMarks())
		}
		tree := parseWith(t, sql, keywords.DialectPostgreSQL, opts...)
		stmt, ok := tree.Statements[0].(*ast.DeleteStatement)
		if !ok {
			t.Fatalf("got %T, want DELETE", tree.Statements[0])
		}
		if (stmt.TableNameDots() == 0) != stable {
			t.Errorf("stable = %v, target dots = %08b", stable, stmt.TableNameDots())
		}
	}
}

// TestStableNameMarks pins that WithStableNameMarks restores the marks the
// fingerprints were stored with: no delimiters kept for an engine-reserved
// word, no whole-path mark.
func TestStableNameMarks(t *testing.T) {
	const sql = `SELECT "window" FROM t`
	render := func(opts ...parser.ParserOption) string {
		p := parser.GetParser()
		defer parser.PutParser(p)
		p.ApplyOptions(append([]parser.ParserOption{parser.WithDialect("postgresql")}, opts...)...)
		tkz := tokenizer.GetTokenizer()
		defer tokenizer.PutTokenizer(tkz)
		tkz.SetDialect(keywords.DialectPostgreSQL)
		tokens, err := tkz.TokenizeString(sql)
		if err != nil {
			t.Fatalf("tokenize: %v", err)
		}
		tree, err := p.ParseFromModelTokens(tokens)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		defer ast.ReleaseAST(tree)
		return tree.SQL()
	}
	if got := render(); got != `SELECT "window" FROM t` {
		t.Errorf("default marks: %q, want the quotes kept", got)
	}
	if got := render(parser.WithStableNameMarks()); got != `SELECT window FROM t` {
		t.Errorf("stable marks: %q, want the quotes dropped as before", got)
	}
}
