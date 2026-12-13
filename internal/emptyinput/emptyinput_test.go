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
