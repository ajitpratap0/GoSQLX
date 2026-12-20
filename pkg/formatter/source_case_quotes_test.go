// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestBareIsKeywordMatchesLexer holds the tokenizer-free path of
// bareIsKeyword (tokhook.WordType) to tokenizing the name, for every keyword
// of every dialect in three cases and for words that are no keyword.
func TestBareIsKeywordMatchesLexer(t *testing.T) {
	words := []string{"id", "users", "Status", "CreatedAt", "dbo", "_x1", "a1_b", "x", "user_id", "MAX", "ROW", "END", "TO"}
	for _, d := range keywords.AllDialects() {
		for _, k := range keywords.DialectKeywords(d) {
			words = append(words, k.Word, strings.ToLower(k.Word), strings.ToUpper(k.Word[:1])+strings.ToLower(k.Word[1:]))
		}
	}
	dialects := append([]string{""}, func() (ds []string) {
		for _, d := range keywords.AllDialects() {
			ds = append(ds, string(d))
		}
		return ds
	}()...)
	checked := 0
	for _, w := range words {
		if !plainWord(w) {
			continue
		}
		for _, d := range dialects {
			if got, want := bareIsKeyword(w, d), bareIsKeywordLexed(w, d); got != want {
				t.Errorf("bareIsKeyword(%q, %q) = %v, tokenizing gives %v", w, d, got, want)
			}
			checked++
		}
	}
	if checked < 1000 {
		t.Fatalf("only %d words checked", checked)
	}
}

// TestSourceQuotesKeptAllocs checks that the quote check of a certified
// format call does not allocate, also when the renderer writes delimited
// source names bare.
func TestSourceQuotesKeptAllocs(t *testing.T) {
	src := []models.TokenWithSpan{
		{Token: models.Token{Type: models.TokenTypeSelect, Value: "SELECT"}},
		{Token: models.Token{Type: models.TokenTypeDoubleQuotedString, Value: "id", Quote: '"'}},
		{Token: models.Token{Type: models.TokenTypeFrom, Value: "FROM"}},
		{Token: models.Token{Type: models.TokenTypeDoubleQuotedString, Value: "Users", Quote: '"'}},
		{Token: models.Token{Type: models.TokenTypeWhere, Value: "WHERE"}},
		{Token: models.Token{Type: models.TokenTypeIdentifier, Value: "a"}},
		{Token: models.Token{Type: models.TokenTypeEq, Value: "="}},
		{Token: models.Token{Type: models.TokenTypeSingleQuotedString, Value: "it's", Quote: '\''}},
	}
	out := `SELECT id FROM "Users" WHERE a = 'it''s'`
	c := spellgate.Certificate{OK: true, Literals: 1, Delimited: 2}
	if !sourceQuotesKept(out, src, "postgresql", c) {
		t.Fatal("quotes not kept")
	}
	if n := testing.AllocsPerRun(100, func() { sourceQuotesKept(out, src, "postgresql", c) }); n != 0 {
		t.Errorf("%v allocs per call, want 0", n)
	}
}
