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

package ast

import (
	"encoding/json"
	"testing"
)

func bqStringLiteral(prefix, text string) *LiteralValue {
	lit := &LiteralValue{Value: text, Type: "string"}
	lit.EnsureExtras().Prefix = prefix
	return lit
}

// TestBigQueryRawStringSQL pins how a raw string is written: verbatim, with
// the first delimiter that holds the text unchanged, and as an ordinary
// string with the same value when no raw form can.
func TestBigQueryRawStringSQL(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
		text   string
		want   string
	}{
		{"plain", "r", `a\d`, `r'a\d'`},
		{"empty", "r", ``, `r''`},
		{"single quote inside uses double", "r", `it's`, `r"it's"`},
		{"both quotes use triple single", "r", `a'b"c`, `r'''a'b"c'''`},
		{"escaped quote stays in single", "r", `it\'s`, `r'it\'s'`},
		{"line break needs triple", "r", "a\nb", "r'''a\nb'''"},
		{"triple double when single forms fail", "r", "a'''b\nc", `r"""a'''b` + "\n" + `c"""`},
		{"every raw form fails", "r", "a'''b\n\"\"\"c", `'a\'\'\'b\n"""c'`},
		{"text ending in quote avoids ambiguous triple", "r", `a'`, `r"a'"`},
		{"trailing backslash falls back", "r", `a\`, `'a\\'`},
		{"nul falls back", "r", "a\x00b", `'a\0b'`},
		{"raw bytes", "rb", `a\d`, `rb'a\d'`},
		{"raw bytes fallback is bytes", "rb", `a\`, `b'a\\'`},
		{"uppercase prefix is normalised", "R", `x`, `r'x'`},
		{"bytes", "b", "ab", `b'ab'`},
		{"bytes escapes line break", "b", "a\nb", `b'a\nb'`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := bqStringLiteral(tt.prefix, tt.text).SQL(); got != tt.want {
				t.Errorf("SQL() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestBigQueryRawStringFallbackKeepsQuoteValid checks the ordinary-string
// fallback escapes a quote the BigQuery way (a backslash) instead of
// doubling it, which BigQuery reads as two adjacent literals.
func TestBigQueryRawStringFallbackKeepsQuoteValid(t *testing.T) {
	got := bqStringLiteral("r", "it's\\").SQL()
	if want := `'it\'s\\'`; got != want {
		t.Errorf("SQL() = %q, want %q", got, want)
	}
}

func TestBigQueryDataTypeWithAnglesIsPlain(t *testing.T) {
	for _, typ := range []string{
		"ARRAY<INT64>",
		"STRUCT<a INT64, b STRING>",
		"ARRAY<STRUCT<a INT64, b ARRAY<STRING>>>",
		"STRUCT<INT64, STRING>",
	} {
		if !dataTypeIsPlain(typ) {
			t.Errorf("dataTypeIsPlain(%q) = false, want true", typ)
		}
	}
	for _, typ := range []string{"my type", "a b", "ARRAY<INT64> x"} {
		if dataTypeIsPlain(typ) {
			t.Errorf("dataTypeIsPlain(%q) = true, want false", typ)
		}
	}
}

// TestBackslashQuoteLiteral pins how a BigQuery string is written: a quote is
// \' (never a doubled quote), the flag survives JSON, and the shared
// immutable metadata is never mutated through a setter.
func TestBackslashQuoteLiteral(t *testing.T) {
	newLit := func(text string) *LiteralValue {
		l := &LiteralValue{Value: text, Type: "string"}
		l.SetBackslashQuote(true)
		return l
	}
	for _, tt := range []struct{ text, want string }{
		{"abc", `'abc'`},
		{"it's", `'it\'s'`},
		{`a\b`, `'a\\b'`},
		{"a\nb", `'a\nb'`},
		{"a\x00b", `'a\000b'`},
		{"caf\u00e9", "'caf\u00e9'"},
	} {
		if got := newLit(tt.text).SQL(); got != tt.want {
			t.Errorf("SQL(%q) = %q, want %q", tt.text, got, tt.want)
		}
	}

	a, b := newLit("x"), newLit("y")
	a.EnsureExtras().Prefix = "r"
	if b.DialectExtras().Prefix != "" || !b.DialectExtras().BackslashQuote {
		t.Errorf("mutating one literal's metadata changed another: %+v", b.DialectExtras())
	}
	b.SetBackslashQuote(false)
	if got := b.DialectExtras(); got != (LiteralExtras{}) {
		t.Errorf("after clearing, extras = %+v, want zero", got)
	}
	c := newLit("z")
	c.SetRawBackslash(true)
	if got := c.DialectExtras(); !got.RawBackslash || !got.BackslashQuote {
		t.Errorf("flags are independent, got %+v", got)
	}

	data, err := json.Marshal(newLit("it's"))
	if err != nil {
		t.Fatal(err)
	}
	var back LiteralValue
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if !back.DialectExtras().BackslashQuote || back.SQL() != `'it\'s'` {
		t.Errorf("JSON round trip lost the flag: %s -> %+v", data, back.DialectExtras())
	}
}
