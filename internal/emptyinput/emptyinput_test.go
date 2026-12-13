// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package emptyinput

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func TestOnlyTerminators(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		only bool // OnlyTerminators
		has  bool // HasStatementTokens
	}{
		{"", true, false},
		{"  \n", true, false},
		{";", true, false},
		{"-- c\n;", true, false},
		{"/*! SET x=1 */;", true, true},
		{"/*!40101 SET NAMES utf8 */ ;\n/*! SET y=2 */;", true, true},
		{"/*! SET x=1 */", true, false},
		{"SELECT 1", false, true},
		{"/*! SET x=1 */; SELECT 1;", false, true},
	} {
		tkz := tokenizer.GetTokenizer()
		tkz.SetDialect(keywords.DialectMySQL)
		tkz.KeepExecutableComments(true)
		tokens, err := tkz.TokenizeString(tc.sql)
		if err != nil {
			tokenizer.PutTokenizer(tkz)
			t.Fatalf("tokenize %q: %v", tc.sql, err)
		}
		if got := OnlyTerminators(tokens); got != tc.only {
			t.Errorf("OnlyTerminators(%q) = %v, want %v", tc.sql, got, tc.only)
		}
		if got := HasStatementTokens(tokens, tkz.Comments); got != tc.has {
			t.Errorf("HasStatementTokens(%q) = %v, want %v", tc.sql, got, tc.has)
		}
		tokenizer.PutTokenizer(tkz)
	}
}

// TestHoldsNoStatementsScreen checks that the startsWithWord screen only
// short-cuts inputs the tokenizer also finds statements in.
func TestHoldsNoStatementsScreen(t *testing.T) {
	inputs := []string{
		"SELECT 1", "  select", ";;x", "\n\tGO", "go;", "_a", "1", "9 ;",
		"SELECT a FROM t WHERE s = 'unterminated", "DELIMITER //", "x\u00a0",
		"", " ", ";", "-- c", "/* c */", "/*! SET x=1 */;", "#c", "\xef\xbb\xbfSELECT 1", "'", "\"",
	}
	for _, d := range []keywords.SQLDialect{"", keywords.DialectMySQL, keywords.DialectSQLServer, keywords.DialectOracle, keywords.DialectPostgreSQL} {
		for _, sql := range inputs {
			slow := tokenizesToNoStatements(sql, d)
			if startsWithWord(sql) && slow {
				t.Errorf("%s %q: screen says statements, tokenizer says none", d, sql)
			}
			if got := HoldsNoStatements(sql, d); got != slow {
				t.Errorf("%s %q: HoldsNoStatements = %v, tokenizer = %v", d, sql, got, slow)
			}
		}
	}
}
