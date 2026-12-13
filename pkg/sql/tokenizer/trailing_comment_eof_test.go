// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package tokenizer

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestTokenize_SingleEOFAfterTrailingComment pins that input ending in a
// comment (a MySQL/MariaDB executable comment's "*/" included) yields exactly
// one EOF token, at the end of the input. The tokenizer used to emit a
// second, empty EOF token before the final one.
func TestTokenize_SingleEOFAfterTrailingComment(t *testing.T) {
	cases := []struct {
		name    string
		dialect keywords.SQLDialect
		keep    bool // KeepExecutableComments
		sql     string
		want    []models.TokenType // non-EOF token types
	}{
		{"mysql executable unwrapped", keywords.DialectMySQL, false, "/*! SET x=1 */", []models.TokenType{models.TokenTypeSet, models.TokenTypeIdentifier, models.TokenTypeEq, models.TokenTypeNumber}},
		{"mysql executable after select", keywords.DialectMySQL, false, "SELECT 1 /*! , 2 */ ", []models.TokenType{models.TokenTypeSelect, models.TokenTypeNumber, models.TokenTypeComma, models.TokenTypeNumber}},
		{"mariadb versioned executable", keywords.DialectMariaDB, false, "SELECT 1 /*M!100100 , 2 */", []models.TokenType{models.TokenTypeSelect, models.TokenTypeNumber, models.TokenTypeComma, models.TokenTypeNumber}},
		{"mysql executable kept", keywords.DialectMySQL, true, "/*! SET x=1 */", nil},
		{"mysql executable kept after select", keywords.DialectMySQL, true, "SELECT 1 /*!40101 , 2 */", []models.TokenType{models.TokenTypeSelect, models.TokenTypeNumber}},
		{"mysql hash comment", keywords.DialectMySQL, false, "SELECT 1 # done", []models.TokenType{models.TokenTypeSelect, models.TokenTypeNumber}},
		{"postgresql line comment", keywords.DialectPostgreSQL, false, "SELECT 1 -- done", []models.TokenType{models.TokenTypeSelect, models.TokenTypeNumber}},
		{"generic block comment and newline", "", false, "SELECT 1 /* a */\n-- b\n", []models.TokenType{models.TokenTypeSelect, models.TokenTypeNumber}},
		{"comment only", "", false, "-- nothing", nil},
		{"executable comment then semicolon", keywords.DialectMySQL, false, "/*! SET x=1 */;", []models.TokenType{models.TokenTypeSet, models.TokenTypeIdentifier, models.TokenTypeEq, models.TokenTypeNumber, models.TokenTypeSemicolon}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, viaString := range []bool{false, true} {
				tkz := GetTokenizer()
				if tc.dialect != "" {
					tkz.SetDialect(tc.dialect)
				}
				tkz.KeepExecutableComments(tc.keep)
				var (
					tokens []models.TokenWithSpan
					err    error
				)
				if viaString {
					tokens, err = tkz.TokenizeString(tc.sql)
				} else {
					tokens, err = tkz.Tokenize([]byte(tc.sql))
				}
				if err != nil {
					PutTokenizer(tkz)
					t.Fatalf("tokenize (string=%v): %v", viaString, err)
				}
				var got []models.TokenType
				eofs := 0
				for _, tok := range tokens {
					if tok.Token.Type == models.TokenTypeEOF {
						eofs++
						continue
					}
					got = append(got, tok.Token.Type)
				}
				if eofs != 1 || tokens[len(tokens)-1].Token.Type != models.TokenTypeEOF {
					t.Errorf("string=%v: %d EOF tokens (last %v), want exactly one, last", viaString, eofs, tokens[len(tokens)-1].Token.Type)
				}
				if len(got) != len(tc.want) {
					t.Errorf("string=%v: token types %v, want %v", viaString, got, tc.want)
				} else {
					for i := range got {
						if got[i] != tc.want[i] {
							t.Errorf("string=%v: token %d type %v, want %v", viaString, i, got[i], tc.want[i])
						}
					}
				}
				end := naiveLocation([]byte(tc.sql), len(tc.sql))
				if eof := tokens[len(tokens)-1]; eof.Start != end || eof.End != end {
					t.Errorf("string=%v: EOF span %+v-%+v, want %+v", viaString, eof.Start, eof.End, end)
				}
				PutTokenizer(tkz)
			}
		})
	}
}
