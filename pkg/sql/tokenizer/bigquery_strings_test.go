// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tokenizer

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func bigQueryTokens(t *testing.T, input string) []models.TokenWithSpan {
	t.Helper()
	tkz, err := NewWithDialect(keywords.DialectBigQuery)
	if err != nil {
		t.Fatalf("NewWithDialect(bigquery): %v", err)
	}
	return tokenize(t, tkz, input)
}

// TestBigQueryStrings pins how BigQuery's string forms are lexed. The cases
// follow the lexical structure chapter of the BigQuery reference.
func TestBigQueryStrings(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantType  models.TokenType
		wantValue string
		wantQuote rune
	}{
		{"double quoted is a string", `"abc"`, models.TokenTypeSingleQuotedString, "abc", '"'},
		{"double quoted empty", `""`, models.TokenTypeSingleQuotedString, "", '"'},
		{"escaped double quote", `"say \"hi\""`, models.TokenTypeSingleQuotedString, `say "hi"`, '"'},
		{"escaped single quote", `'it\'s'`, models.TokenTypeSingleQuotedString, "it's", '\''},
		{"escape sequences", `"a\nb\tc"`, models.TokenTypeSingleQuotedString, "a\nb\tc", '"'},
		{"triple double", `"""abc"""`, models.TokenTypeTripleDoubleQuotedString, "abc", '"'},
		{"triple single", `'''abc'''`, models.TokenTypeTripleSingleQuotedString, "abc", '\''},
		{"triple holds quotes and lines", "'''a'b\"c\nd'''", models.TokenTypeTripleSingleQuotedString, "a'b\"c\nd", '\''},
		{"triple decodes escapes", `'''a\nb'''`, models.TokenTypeTripleSingleQuotedString, "a\nb", '\''},
		{"raw single", `r'a\d'`, models.TokenTypeSingleQuotedString, `a\d`, 'r'},
		{"raw upper double", `R"a\d"`, models.TokenTypeSingleQuotedString, `a\d`, 'r'},
		{"raw keeps escaped quote", `r'it\'s'`, models.TokenTypeSingleQuotedString, `it\'s`, 'r'},
		{"raw triple", `r"""a\d "q" """`, models.TokenTypeSingleQuotedString, `a\d "q" `, 'r'},
		{"bytes", `b'abc'`, models.TokenTypeSingleQuotedString, "abc", 'b'},
		{"bytes upper", `B"a\nb"`, models.TokenTypeSingleQuotedString, "a\nb", 'b'},
		{"raw bytes rb", `rb'a\d'`, models.TokenTypeSingleQuotedString, `a\d`, 'R'},
		{"raw bytes BR", `BR'a\d'`, models.TokenTypeSingleQuotedString, `a\d`, 'R'},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			toks := bigQueryTokens(t, tt.input)
			if len(toks) != 1 {
				t.Fatalf("want 1 token, got %d: %+v", len(toks), toks)
			}
			got := toks[0].Token
			if got.Type != tt.wantType || got.Value != tt.wantValue || got.Quote != tt.wantQuote {
				t.Errorf("got {type %d, value %q, quote %q}, want {type %d, value %q, quote %q}",
					got.Type, got.Value, got.Quote, tt.wantType, tt.wantValue, tt.wantQuote)
			}
		})
	}
}

// TestBigQueryNotPrefixes checks that a word that merely looks like an
// introducer stays an identifier when no quote follows it directly.
func TestBigQueryNotPrefixes(t *testing.T) {
	for _, input := range []string{"r 'x'", "b 'x'", "rb 'x'", "bb'x'", "rr'x'", "r"} {
		toks := bigQueryTokens(t, input)
		if toks[0].Token.Type != models.TokenTypeIdentifier || toks[0].Token.Quote != 0 {
			t.Errorf("%q: first token = %+v, want a plain identifier", input, toks[0].Token)
		}
	}
}

// TestBigQueryOtherDialectsKeepDoubleQuotedIdentifiers is the parity guard:
// outside BigQuery a double-quoted word is still a delimited name.
func TestBigQueryOtherDialectsKeepDoubleQuotedIdentifiers(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSnowflake, keywords.DialectClickHouse} {
		tkz, err := NewWithDialect(d)
		if err != nil {
			t.Fatal(err)
		}
		toks := tokenize(t, tkz, `"abc" r'x'`)
		if toks[0].Token.Type != models.TokenTypeDoubleQuotedString {
			t.Errorf("%s: \"abc\" lexed as type %d, want the double-quoted name type", d, toks[0].Token.Type)
		}
		if toks[1].Token.Type != models.TokenTypeIdentifier || toks[1].Token.Value != "r" {
			t.Errorf("%s: r'x' must stay an identifier followed by a string, got %+v", d, toks[1].Token)
		}
	}
}

func TestBigQueryHashComment(t *testing.T) {
	toks := bigQueryTokens(t, "SELECT 1 # a comment\n, 2")
	var values []string
	for _, tk := range toks {
		values = append(values, tk.Token.Value)
	}
	want := []string{"SELECT", "1", ",", "2"}
	if len(values) != len(want) {
		t.Fatalf("tokens = %q, want %q", values, want)
	}
	for i := range want {
		if values[i] != want[i] {
			t.Fatalf("tokens = %q, want %q", values, want)
		}
	}
}

func TestBigQueryQuestionMarkIsPlaceholder(t *testing.T) {
	toks := bigQueryTokens(t, "SELECT ?")
	if toks[1].Token.Type != models.TokenTypePlaceholder || toks[1].Token.Value != "?" {
		t.Errorf("? lexed as %+v, want a placeholder", toks[1].Token)
	}
}

func TestBigQueryUnterminatedStrings(t *testing.T) {
	tkz, err := NewWithDialect(keywords.DialectBigQuery)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{`"abc`, `r'abc`, `r'abc\'`, `b"abc`, `'''abc''`, `"""abc`, `r"""abc"`} {
		if _, err := tkz.Tokenize([]byte(input)); err == nil {
			t.Errorf("Tokenize(%q) succeeded, want an unterminated string error", input)
		}
	}
}

func TestBigQueryRawStringPositions(t *testing.T) {
	toks := bigQueryTokens(t, "SELECT r'''a\nb''' AS x")
	if len(toks) != 4 {
		t.Fatalf("want 4 tokens, got %d", len(toks))
	}
	if as := toks[2].Start; as.Line != 2 {
		t.Errorf("AS starts on line %d, want 2", as.Line)
	}
}

// TestBigQueryBytesEscapes pins the value of BigQuery bytes literals: in
// b'..' an \xhh or \ooo escape names one byte, not a character, so b'\xff'
// is the single byte 0xff (GoogleSQL lexical structure: "Decodes to a single
// Unicode character (in string literals) or byte (in bytes literals)"). Raw
// bytes (rb, br, any case) keep the backslash.
func TestBigQueryBytesEscapes(t *testing.T) {
	tests := []struct {
		input, want string
		quote       rune
	}{
		{`b'\xff'`, "\xff", 'b'},
		{`B"\x00\xfe\X41"`, "\x00\xfeA", 'b'},
		{`b'\377\101'`, "\xffA", 'b'},
		{`b'\000'`, "\x00", 'b'},
		{`b'\x1a\x7f'`, "\x1a\x7f", 'b'},
		{`b'é\xe9'`, "é\xe9", 'b'},
		{`rb'\xff'`, `\xff`, 'R'},
		{`bR'\377'`, `\377`, 'R'},
		{`br'a\''`, `a\'`, 'R'},
		// A string after a bytes literal decodes characters again.
		{`'\xff'`, "\u00ff", '\''},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			toks := bigQueryTokens(t, "SELECT "+tt.input)
			if len(toks) < 2 {
				t.Fatalf("got %d tokens", len(toks))
			}
			got := toks[1].Token
			if got.Value != tt.want || got.Quote != tt.quote {
				t.Errorf("value %q quote %q, want %q quote %q", got.Value, got.Quote, tt.want, tt.quote)
			}
		})
	}
	// The bytes flag does not leak into the next literal.
	toks := bigQueryTokens(t, `SELECT b'\xff', '\xff'`)
	if len(toks) < 4 || toks[3].Token.Value != "\u00ff" {
		t.Fatalf("string after bytes literal: %+v", toks)
	}
}
