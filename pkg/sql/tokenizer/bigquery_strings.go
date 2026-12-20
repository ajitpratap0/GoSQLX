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
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// This file lexes the BigQuery string forms that other dialects do not have:
//
//	"text"        a double-quoted string (BigQuery has no double-quoted names)
//	'''text'''    a triple-quoted string, also with three double quotes
//	r'a\d'        a raw string: a backslash is an ordinary character
//	b'abc'        a bytes string
//	rb'a\d'       a raw bytes string (br is the same)
//
// A plain "text" is returned as a TokenTypeSingleQuotedString with Quote '"'.
// A triple-quoted string keeps its TokenTypeTripleSingleQuotedString and
// TokenTypeTripleDoubleQuotedString types with the escapes decoded. The
// prefixed forms are TokenTypeSingleQuotedString tokens whose Quote is the
// introducer: 'r' (raw), 'b' (bytes), 'R' (raw bytes written rb) or 'B'
// (raw bytes written br). A raw string's Value
// is the text between the quotes exactly as written, which is also the value
// of the string, so the parser can write it with or without the introducer.

// Introducer markers stored in Token.Quote for BigQuery prefixed strings.
const (
	bigQueryRawQuote      = 'r'
	bigQueryBytesQuote    = 'b'
	bigQueryRawBytesQuote = 'R'
	// bigQueryBytesRawQuote is a raw bytes string written br'..', kept
	// apart from rb'..' so that formatting writes the introducer back as
	// written.
	bigQueryBytesRawQuote = 'B'
)

// quotedStringTokenType is quotedStringType for the active dialect: a
// BigQuery "..." is a string literal, so it gets the string token type
// rather than the identifier-like double-quoted one.
func (t *Tokenizer) quotedStringTokenType(originalQuote rune) models.TokenType {
	if originalQuote == '"' && t.bigQueryLexing() {
		return models.TokenTypeSingleQuotedString
	}
	return quotedStringType(originalQuote)
}

// bigQueryStringPrefix classifies a one- or two-letter word written directly
// before a quote: it returns the Quote marker for r, b, rb and br (any case),
// or 0 when the word is not a string introducer.
func bigQueryStringPrefix(word string) rune {
	switch len(word) {
	case 1:
		switch word[0] {
		case 'r', 'R':
			return bigQueryRawQuote
		case 'b', 'B':
			return bigQueryBytesQuote
		}
	case 2:
		a, b := word[0]|0x20, word[1]|0x20
		switch {
		case a == 'r' && b == 'b':
			return bigQueryRawBytesQuote
		case a == 'b' && b == 'r':
			return bigQueryBytesRawQuote
		}
	}
	return 0
}

// readBigQueryPrefixedString lexes r'..', b'..' and rb'..' once the
// introducer word has been consumed. t.pos is on the opening quote.
func (t *Tokenizer) readBigQueryPrefixedString(out *models.Token, kind rune) error {
	quote := rune(t.input[t.pos.Index])
	if kind == bigQueryBytesQuote {
		// Escapes are decoded as in a plain string, except that \xhh and
		// \ooo name a byte (any of 0x00-0xFF) rather than a character.
		var inner models.Token
		t.bqBytes = true
		err := t.readQuotedString(&inner, quote)
		t.bqBytes = false
		if err != nil {
			return err
		}
		return setToken(out, models.Token{Type: models.TokenTypeSingleQuotedString, Value: inner.Value, Quote: kind})
	}
	tok, err := t.readRawString(quote, kind)
	return storeToken(out, tok, err)
}

// readRawString reads the body of a raw string. A backslash and the
// character after it are kept as written (so r'\” holds \'), the quote is
// never doubled, and a triple-quoted body may span lines. The Value is a
// substring of the input.
func (t *Tokenizer) readRawString(quote rune, kind rune) (models.Token, error) {
	startPos := t.pos
	in := t.input
	triple := t.pos.Index+2 < len(in) && rune(in[t.pos.Index+1]) == quote && rune(in[t.pos.Index+2]) == quote
	open := 1
	if triple {
		open = 3
	}
	for range open {
		t.pos.AdvanceRune(quote, 1)
	}
	start := t.pos.Index
	for t.pos.Index < len(in) {
		c := in[t.pos.Index]
		switch {
		case rune(c) == quote:
			if !triple {
				end := t.pos.Index
				t.pos.AdvanceRune(quote, 1)
				return models.Token{Type: models.TokenTypeSingleQuotedString, Value: t.src[start:end], Quote: kind}, nil
			}
			if t.pos.Index+2 < len(in) && rune(in[t.pos.Index+1]) == quote && rune(in[t.pos.Index+2]) == quote {
				end := t.pos.Index
				for range 3 {
					t.pos.AdvanceRune(quote, 1)
				}
				return models.Token{Type: models.TokenTypeSingleQuotedString, Value: t.src[start:end], Quote: kind}, nil
			}
			t.pos.AdvanceRune(quote, 1)
		case c == '\\' && t.pos.Index+1 < len(in):
			t.pos.AdvanceRune('\\', 1)
			r, size := utf8.DecodeRune(in[t.pos.Index:])
			t.pos.AdvanceRune(r, size)
		default:
			r, size := utf8.DecodeRune(in[t.pos.Index:])
			t.pos.AdvanceRune(r, size)
		}
	}
	return models.Token{}, errors.UnterminatedStringError(t.toSQLPosition(startPos), t.src)
}
