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
	"math/rand"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

func hasNonASCIIByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// TestFoldsToASCIIExhaustive checks the invariant the non-ASCII keyword
// prefilter relies on, against the Unicode tables of the Go version in use:
// strings.ToUpper maps a non-ASCII rune to pure ASCII exactly for the runes
// foldsToASCII detects (U+0131 and U+017F), and every other non-ASCII rune,
// and every invalid byte, keeps a non-ASCII byte. Since strings.ToUpper maps
// rune by rune, a word with any other non-ASCII rune can never upper-case to
// an (ASCII) keyword.
func TestFoldsToASCIIExhaustive(t *testing.T) {
	folding := 0
	for r := rune(utf8.RuneSelf); r <= utf8.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue // surrogates cannot appear in valid UTF-8
		}
		s := string(r)
		upperASCII := !hasNonASCIIByte(strings.ToUpper(s))
		if got := foldsToASCII(s); got != upperASCII {
			t.Fatalf("U+%04X: strings.ToUpper is ASCII = %v, foldsToASCII = %v", r, upperASCII, got)
		}
		// Embedded in an ASCII word the answer must not change.
		if got := foldsToASCII("a" + s + "b"); got != upperASCII {
			t.Fatalf("a U+%04X b: foldsToASCII = %v, want %v", r, got, upperASCII)
		}
		if upperASCII {
			folding++
		}
	}
	if folding != 2 {
		t.Fatalf("%d non-ASCII runes upper-case to ASCII, want 2 (U+0131, U+017F)", folding)
	}
	// Single invalid bytes decode to U+FFFD, which stays non-ASCII.
	for b := utf8.RuneSelf; b <= 0xFF; b++ {
		s := string([]byte{byte(b)})
		if !hasNonASCIIByte(strings.ToUpper(s)) {
			t.Fatalf("invalid byte %#x upper-cases to ASCII", b)
		}
		if foldsToASCII(s) {
			t.Fatalf("foldsToASCII(%#x) = true", b)
		}
	}
	for _, s := range []string{"", "a", "SELECT", "select", "\xc4", "\xc5", "\xb1", "\xbf"} {
		if foldsToASCII(s) {
			t.Fatalf("foldsToASCII(%q) = true", s)
		}
	}
}

// legacyIsKeyword is IsKeyword before the non-ASCII prefilter.
func legacyIsKeyword(word string) bool {
	if word == "" {
		return false
	}
	var kbuf [keywordKeyBufLen]byte
	if len(word) <= keywordKeyBufLen {
		if h, ok := asciiUpperHash(kbuf[:len(word)], word); ok {
			e := kwLookup(h, kbuf[:len(word)])
			return e != nil && e.isKeyword
		}
	}
	if isASCII(word) {
		return false
	}
	_, ok := keywordTokenTypes[strings.ToUpper(word)]
	return ok
}

// TestNonASCIIKeywordPrefilterParity compares IsKeyword and the token types
// of readIdentifier (through Tokenize) with the unfiltered strings.ToUpper
// lookup over every keyword spelled with U+0131/U+017F and other non-ASCII
// letters, and over random non-ASCII words.
func TestNonASCIIKeywordPrefilterParity(t *testing.T) {
	var words []string
	for k := range keywordTokenTypes {
		words = append(words, k, strings.ToLower(k))
		lower := strings.ToLower(k)
		words = append(words,
			strings.ReplaceAll(lower, "i", "ı"),
			strings.ReplaceAll(lower, "s", "ſ"),
			strings.ReplaceAll(lower, "e", "é"),
			k+"é", "é"+k, k+"ı", k+"ſ")
	}
	r := rand.New(rand.NewSource(3))
	alpha := []rune("abcdefsiSIı ſéßÄжΣ漢_0")
	for range 20000 {
		n := 1 + r.Intn(10)
		var b strings.Builder
		for range n {
			b.WriteRune(alpha[r.Intn(len(alpha))])
		}
		words = append(words, strings.ReplaceAll(b.String(), " ", ""))
	}
	for _, w := range words {
		if w == "" {
			continue
		}
		if got, want := IsKeyword(w), legacyIsKeyword(w); got != want {
			t.Fatalf("IsKeyword(%q) = %v, want %v", w, got, want)
		}
	}

	// Token types through the tokenizer, including the compound-keyword
	// join (ident + " " + next) of non-ASCII words.
	for k := range compoundKeywordTypes {
		parts := strings.SplitN(strings.ToLower(k), " ", 2)
		if len(parts) != 2 {
			continue
		}
		for _, sql := range []string{
			strings.ReplaceAll(parts[0], "i", "ı") + " " + parts[1],
			parts[0] + " " + strings.ReplaceAll(parts[1], "s", "ſ"),
			parts[0] + "é " + parts[1],
			parts[0] + " " + parts[1] + "é",
		} {
			checkTokenTypesMatchUnfiltered(t, sql)
		}
	}
	for _, w := range words[:2000] {
		checkTokenTypesMatchUnfiltered(t, w)
	}
}

// checkTokenTypesMatchUnfiltered tokenizes sql and checks each bare word's
// type against the strings.ToUpper lookup the prefilter skips.
func checkTokenTypesMatchUnfiltered(t *testing.T, sql string) {
	t.Helper()
	tkz := GetTokenizer()
	defer PutTokenizer(tkz)
	toks, err := tkz.TokenizeString(sql)
	if err != nil {
		return // same input fails the same way before and after
	}
	for _, tok := range toks {
		if tok.Token.Word == nil || tok.Token.Type == models.TokenTypeEOF {
			continue
		}
		v := tok.Token.Value
		want := models.TokenTypeIdentifier
		if typ, ok := compoundKeywordTypes[strings.ToUpper(v)]; ok && strings.Contains(v, " ") {
			want = typ
		} else if typ, ok := keywordTokenTypes[strings.ToUpper(v)]; ok {
			want = typ
		}
		if tok.Token.Type != want {
			t.Fatalf("%q: token %q has type %v, want %v", sql, v, tok.Token.Type, want)
		}
	}
}
