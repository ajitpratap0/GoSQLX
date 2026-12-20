// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/parsehook"
	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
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
// source names bare. (A literal the tokenizer must decode, one with a doubled
// or escaped quote, costs the one allocation its decoding costs the source
// tokenization too.)
func TestSourceQuotesKeptAllocs(t *testing.T) {
	src := []models.TokenWithSpan{
		{Token: models.Token{Type: models.TokenTypeSelect, Value: "SELECT"}},
		{Token: models.Token{Type: models.TokenTypeDoubleQuotedString, Value: "id", Quote: '"'}},
		{Token: models.Token{Type: models.TokenTypeFrom, Value: "FROM"}},
		{Token: models.Token{Type: models.TokenTypeDoubleQuotedString, Value: "Users", Quote: '"'}},
		{Token: models.Token{Type: models.TokenTypeWhere, Value: "WHERE"}},
		{Token: models.Token{Type: models.TokenTypeIdentifier, Value: "a"}},
		{Token: models.Token{Type: models.TokenTypeEq, Value: "="}},
		{Token: models.Token{Type: models.TokenTypeSingleQuotedString, Value: "its", Quote: '\''}},
	}
	out := `SELECT id FROM "Users" WHERE a = 'its'`
	c := spellgate.Certificate{OK: true, Literals: 1, Delimited: 2}
	if !sourceQuotesKept(out, src, "postgresql", c) {
		t.Fatal("quotes not kept")
	}
	if n := testing.AllocsPerRun(100, func() { sourceQuotesKept(out, src, "postgresql", c) }); n != 0 {
		t.Errorf("%v allocs per call, want 0", n)
	}
}

// TestSourceQuotesKeptLexesLikeTokenizer checks sourceQuotesKept on outputs
// that keep or change the source's string literals and delimited names,
// written so that a scanner that lexes strings and comments unlike the
// dialect's tokenizer (backslash escapes, # comments, nested block comments)
// would miscount them, and on literals moved or changed in place.
func TestSourceQuotesKeptLexesLikeTokenizer(t *testing.T) {
	const unpivot = " FROM T UNPIVOT %s NULLS (V FOR K IN (A, B)) U WHERE include = 1"
	up := func(head, word string) string { return head + strings.Replace(unpivot, "%s", word, 1) }
	cases := []struct {
		dialect, src, out string
		want              bool
	}{
		{"bigquery", up(`SELECT 'a\'\''`, "'INCLUDE'"), up(`SELECT 'a\'\''`, "'INCLUDE'"), true},
		{"bigquery", up(`SELECT 'a\'\''`, "'INCLUDE'"), up(`SELECT 'a\'\''`, "INCLUDE"), false},
		{"bigquery", up(`SELECT 'a\'b', 'c\'d'`, "'INCLUDE'"), up(`SELECT 'a\'b', 'c\'d'`, "INCLUDE"), false},
		{"clickhouse", `SELECT 'a\'\'', 'x' FROM T`, `SELECT 'a\'\'', x FROM T`, false},
		{"snowflake", `SELECT 'a\'\'', 'x' FROM T`, `SELECT 'a\'\'', x FROM T`, false},
		{"redshift", `SELECT 'a\'\'', 'x' FROM T`, `SELECT 'a\'\'', x FROM T`, false},
		{"mysql", `SELECT 'a\'\'', 'x' FROM T`, `SELECT 'a\'\'', x FROM T`, false},
		{"bigquery", up("SELECT 1 # 'x'\n", "'INCLUDE'"), up("SELECT 1 # 'x'\n", "INCLUDE"), false},
		{"bigquery", up("SELECT 1", "'INCLUDE'") + " # 'x'", up("SELECT 1", "INCLUDE") + " # 'x'", false},
		{"postgresql", "SELECT 1 /* /* */ 'x' */ FROM F() WITH 'ORDINALITY' AS X(A, ordinality)",
			"SELECT 1 /* /* */ 'x' */ FROM F() WITH ORDINALITY AS X(A, ordinality)", false},
		{"sqlserver", "SELECT 1 /* /* */ 'x' */, 'y' FROM T", "SELECT 1 /* /* */ 'x' */, y FROM T", false},
		{"postgresql", `SELECT 'a', "b" FROM T`, `SELECT 'a', "b" FROM T`, true},
		{"postgresql", `SELECT 'a', "b" FROM T`, `SELECT "b", 'a' FROM T`, false},
		{"postgresql", `SELECT 'a', 'b' FROM T`, `SELECT 'b', 'a' FROM T`, false},
		{"postgresql", `SELECT 'a' FROM T`, `SELECT 'A' FROM T`, false},
		{"postgresql", `SELECT 'a' FROM T`, `SELECT "a" FROM T`, false},
		{"postgresql", `SELECT $$a$$ FROM T`, `SELECT 'a' FROM T`, true},
		{"postgresql", `SELECT "id" FROM T`, `SELECT id FROM T`, true},
		{"postgresql", `SELECT "select" FROM T`, `SELECT select FROM T`, false},
		{"postgresql", `SELECT 'a' FROM T`, `SELECT a FROM T`, false},
		{"postgresql", `SELECT a FROM T`, `SELECT 'a' FROM T`, false},
		{"mysql", "SELECT `a` FROM T", `SELECT "a" FROM T`, false},
	}
	for _, c := range cases {
		src := lexForTest(t, c.src, c.dialect)
		var cert spellgate.Certificate
		for i := range src {
			switch quotedKind(&src[i]) {
			case kindLiteral:
				cert.Literals++
			case kindDelimited:
				cert.Delimited++
			}
		}
		cert.OK = true
		if got := sourceQuotesKept(c.out, src, c.dialect, cert); got != c.want {
			t.Errorf("%s: sourceQuotesKept = %v, want %v\nsrc: %s\nout: %s", c.dialect, got, c.want, c.src, c.out)
		}
	}
}

// lexForTest tokenizes sql in dialect, as the format entry points do.
func lexForTest(t *testing.T, sql, dialect string) []models.TokenWithSpan {
	t.Helper()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	tkz.SetDialect(keywords.SQLDialect(dialect))
	toks, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		t.Fatalf("tokenize %q: %v", sql, err)
	}
	return toks
}

// TestCertificateCountsQuotedKind checks that a certified format parse
// counts the string literals and delimited tokens of the source as
// quotedKind classifies them: sourceQuotesKept stops checking once it has
// matched or skipped that many.
func TestCertificateCountsQuotedKind(t *testing.T) {
	cases := []struct{ dialect, sql string }{
		{"postgresql", `SELECT "a", 'b', $$c$$, E'd' FROM "T" WHERE x = 'y'`},
		{"mysql", "SELECT `a`, 'b', \"c\" FROM `t` WHERE x = 'it\\'s'"},
		{"sqlserver", "SELECT [a b], N'x', 'y' FROM [t]"},
		{"sqlserver", "SELECT `a` FROM t"},
		{"bigquery", `SELECT "a", 'b', r'c' FROM t`},
		{"oracle", `SELECT q'[a]', "B" FROM t`},
		{"clickhouse", "SELECT `a`, 'b' FROM t"},
	}
	for _, c := range cases {
		src := lexForTest(t, c.sql, c.dialect)
		_, cert, release, err := parsehook.ParseTokensForFormat(src, c.sql, keywords.SQLDialect(c.dialect))
		release.Release()
		if err != nil {
			t.Fatalf("%s: %v", c.sql, err)
		}
		if !cert.OK {
			t.Errorf("%s (%s): does not certify", c.sql, c.dialect)
			continue
		}
		var lits, delims int
		for i := range src {
			switch quotedKind(&src[i]) {
			case kindLiteral:
				lits++
			case kindDelimited:
				delims++
			}
		}
		if cert.Literals != lits || cert.Delimited != delims {
			t.Errorf("%s (%s): certificate counts %d literals, %d delimited; quotedKind %d, %d",
				c.sql, c.dialect, cert.Literals, cert.Delimited, lits, delims)
		}
	}
}
