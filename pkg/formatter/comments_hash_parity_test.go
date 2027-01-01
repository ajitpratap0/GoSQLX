// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// refTokenKey, refPairKeys, refOrdinals and refInnerFind are the string-key
// matching placeInner used before innerMatcher, kept verbatim as the
// reference innerMatcher.find must agree with for every source token.
func refTokenKey(tok models.Token) string {
	switch tok.Type {
	case models.TokenTypeEOF, models.TokenTypeSemicolon:
		return ""
	case models.TokenTypeString, models.TokenTypeSingleQuotedString,
		models.TokenTypeTripleSingleQuotedString, models.TokenTypeTripleDoubleQuotedString,
		models.TokenTypeDollarQuotedString, models.TokenTypeByteStringLiteral,
		models.TokenTypeNationalStringLiteral, models.TokenTypeEscapedStringLiteral,
		models.TokenTypeUnicodeStringLiteral, models.TokenTypeHexStringLiteral:
		return "\x00s"
	}
	if v := strings.ToUpper(tok.Value); v != "INNER JOIN" {
		return v
	}
	return "JOIN"
}

func refPairKeys[T any](toks []T, key func(T) string) []string {
	out := make([]string, len(toks))
	for i := range toks {
		next := ""
		if i+1 < len(toks) {
			next = key(toks[i+1])
		}
		if next == "AS" {
			next = ""
			if i+2 < len(toks) {
				next = key(toks[i+2])
			}
		}
		out[i] = key(toks[i]) + "\x01" + next
	}
	return out
}

func refOrdinals(keys []string) (ord []int, total map[string]int) {
	ord = make([]int, len(keys))
	total = make(map[string]int, len(keys))
	for i, k := range keys {
		ord[i] = total[k]
		total[k]++
	}
	return ord, total
}

func refInnerFind(src []models.TokenWithSpan, rt []renderedToken) func(i int) (int, bool) {
	srcKeys := refPairKeys(src, func(t models.TokenWithSpan) string { return refTokenKey(t.Token) })
	rKeys := refPairKeys(rt, func(t renderedToken) string { return refTokenKey(models.Token{Type: t.typ, Value: t.value}) })
	srcOrd, srcTotal := refOrdinals(srcKeys)
	byKey := make(map[string][]int, len(rKeys))
	for i, k := range rKeys {
		byKey[k] = append(byKey[k], i)
	}
	return func(i int) (int, bool) {
		k := srcKeys[i]
		occ := byKey[k]
		if len(occ) != srcTotal[k] || srcOrd[i] >= len(occ) {
			return 0, false
		}
		return occ[srcOrd[i]], true
	}
}

// innerMatchDiff compares innerMatcher.find with refInnerFind for every
// source token, scanning and grouped, with lookups in both directions so
// that the memo is hit and overwritten. It returns how many tokens matched,
// and an error at the first disagreement.
func innerMatchDiff(src []models.TokenWithSpan, rt []renderedToken) (int, error) {
	ref := refInnerFind(src, rt)
	matched := 0
	order := make([]int, 0, 2*len(src))
	for i := range src {
		order = append(order, i)
	}
	for i := len(src) - 1; i >= 0; i-- {
		order = append(order, i)
	}
	for _, group := range []bool{false, true} {
		n, err := innerMatchDiffMode(src, rt, ref, order, group)
		if err != nil {
			return matched, err
		}
		if !group {
			matched = n
		}
	}
	return matched, nil
}

// innerMatchDiffMode runs one mode of innerMatchDiff, returning how many
// tokens matched.
func innerMatchDiffMode(src []models.TokenWithSpan, rt []renderedToken, ref func(int) (int, bool), order []int, group bool) (int, error) {
	scratch := getInnerScratch()
	defer putInnerScratch(scratch)
	var m innerMatcher
	m.init(src, rt, scratch, group)
	matched := 0
	for _, i := range order {
		wr, wok := ref(i)
		gr, gok := m.find(i)
		if gok != wok || (wok && gr != wr) {
			return matched, fmt.Errorf("grouped=%v token %d (%q): find = %d, %v; want %d, %v", group, i, src[i].Token.Value, gr, gok, wr, wok)
		}
		if wok {
			matched++
		}
	}
	return matched, nil
}

// InnerMatchDiff is innerMatchDiff for the source tokens of a statement
// (without EOF) and its rendering out, tokenized as placeInner does, for the
// corpus test in the external package. ok is false when out does not
// tokenize.
func InnerMatchDiff(src []models.TokenWithSpan, out, dialect string) (matched int, ok bool, err error) {
	rt, terr := tokenizeRendered(out, dialect, 0)
	if terr != nil {
		return 0, false, nil
	}
	matched, err = innerMatchDiff(src, rt)
	return matched, true, err
}

// TestInnerMatcherEdgeKeys pins the key equalities the corpus may lack.
func TestInnerMatcherEdgeKeys(t *testing.T) {
	tok := func(typ models.TokenType, v string) models.TokenWithSpan {
		return models.TokenWithSpan{Token: models.Token{Type: typ, Value: v}}
	}
	id := func(v string) models.TokenWithSpan { return tok(models.TokenTypeIdentifier, v) }
	str := models.TokenTypeSingleQuotedString
	cases := []struct {
		name     string
		src, out []models.TokenWithSpan
	}{
		{"case", []models.TokenWithSpan{id("select"), id("a"), id("from"), id("t")},
			[]models.TokenWithSpan{id("SELECT"), id("A"), id("FROM"), id("T")}},
		{"kelvin is not K", []models.TokenWithSpan{id("k"), id("x"), id("k"), id("x")},
			[]models.TokenWithSpan{id("\u212a"), id("X"), id("K"), id("X")}},
		{"long s upper-cases to S", []models.TokenWithSpan{id("ſ"), id("s"), id("S")},
			[]models.TokenWithSpan{id("S"), id("S"), id("ſ")}},
		{"dotless i upper-cases to I", []models.TokenWithSpan{id("ıd"), id("ID")},
			[]models.TokenWithSpan{id("id"), id("Id")}},
		{"inner join is join", []models.TokenWithSpan{id("t"), id("join"), id("u"), id("Inner Join"), id("v")},
			[]models.TokenWithSpan{id("T"), id("INNER JOIN"), id("U"), id("JOIN"), id("V")}},
		{"inner join spelled with dotless i", []models.TokenWithSpan{id("t"), id("ınner joın"), id("u")},
			[]models.TokenWithSpan{id("T"), id("JOIN"), id("U")}},
		{"inner join with other blanks", []models.TokenWithSpan{id("t"), id("INNER  JOIN"), id("u")},
			[]models.TokenWithSpan{id("T"), id("JOIN"), id("U")}},
		{"string literals match any string literal", []models.TokenWithSpan{id("a"), tok(str, "x"), id("b"), tok(models.TokenTypeDollarQuotedString, "y")},
			[]models.TokenWithSpan{id("A"), tok(models.TokenTypeNationalStringLiteral, "z"), id("B"), tok(str, "x")}},
		{"string literal is not its text", []models.TokenWithSpan{id("a"), tok(str, "b"), id("b")},
			[]models.TokenWithSpan{id("A"), id("B"), tok(str, "b")}},
		{"semicolon and empty name share the empty key", []models.TokenWithSpan{id("a"), tok(models.TokenTypeSemicolon, ";"), id("b"), id("")},
			[]models.TokenWithSpan{id("A"), tok(models.TokenTypeDoubleQuotedString, ""), id("B"), tok(models.TokenTypeSemicolon, ";")}},
		{"separator byte in a value", []models.TokenWithSpan{id("a\x01b"), id("c"), id("a"), id("b\x01c")},
			[]models.TokenWithSpan{id("A\x01B"), id("C"), id("A"), id("B\x01C")}},
		{"separator bytes making pair keys collide", []models.TokenWithSpan{id("x\x01y"), id("z"), id("x"), id("y\x01z")},
			[]models.TokenWithSpan{id("x"), id("y\x01z"), id("x\x01y"), id("z")}},
		{"invalid UTF-8 reads as U+FFFD", []models.TokenWithSpan{id("a\xffb"), id("c"), id("a\uFFFDb"), id("c")},
			[]models.TokenWithSpan{id("A\uFFFDB"), id("C"), id("A\xfeB"), id("C")}},
		{"counts must agree", []models.TokenWithSpan{id("a"), id("b"), id("a"), id("b"), id("c")},
			[]models.TokenWithSpan{id("A"), id("B"), id("C")}},
		{"non-ASCII names", []models.TokenWithSpan{id("Straße"), id("ünit"), id("Σίσυφος")},
			[]models.TokenWithSpan{id("STRASSE"), id("ÜNIT"), id("ΣΊΣΥΦΟΣ")}},
	}
	for _, c := range cases {
		rt := make([]renderedToken, len(c.out))
		for i, o := range c.out {
			rt[i] = renderedToken{typ: o.Token.Type, value: o.Token.Value}
		}
		if _, err := innerMatchDiff(c.src, rt); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// refUpperEqual is the reference of upperEqual: equality of the strings.ToUpper
// forms, which strings.EqualFold's simple case folding does not match.
func refUpperEqual(a, b string) bool {
	ua, ub := strings.ToUpper(a), strings.ToUpper(b)
	return ua == ub
}

// TestUpperEqualMatchesToUpper checks upperEqual and the key hash against
// strings.ToUpper on words that fold, upper-case to ASCII, change length or
// are not valid UTF-8.
func TestUpperEqualMatchesToUpper(t *testing.T) {
	words := []string{"", "a", "A", "k", "K", "\u212a", "s", "S", "ſ", "i", "I", "ı", "İ", "ß", "SS", "ss",
		"straße", "STRASSE", "Ǆ", "ǅ", "ǆ", "ﬀ", "FF", "\xff", "\xfe", "\uFFFD", "a\xffb", "A\uFFFDB",
		"inner join", "INNER JOIN", "ınner joın", "join", "JOIN", "\x01", "a\x01", "σ", "Σ", "ς"}
	for _, a := range words {
		for _, b := range words {
			want := refUpperEqual(a, b)
			if got := upperEqual(a, b); got != want {
				t.Errorf("upperEqual(%q, %q) = %v, want %v", a, b, got, want)
			}
			ha, _ := upperHashSep(a)
			hb, _ := upperHashSep(b)
			if want && ha != hb {
				t.Errorf("upperHashSep(%q) != upperHashSep(%q) for equal upper-case forms", a, b)
			}
		}
	}
}

// FuzzUpperEqual compares upperEqual with strings.ToUpper, and the key
// hash and equality with tokenKey, on arbitrary values.
func FuzzUpperEqual(f *testing.F) {
	f.Add("select", "SELECT")
	f.Add("k", "\u212a")
	f.Add("ſ", "S")
	f.Add("ınner joın", "JOIN")
	f.Add("a\xff", "A\uFFFD")
	f.Fuzz(func(t *testing.T, a, b string) {
		if !utf8.ValidString(a) && !utf8.ValidString(b) && len(a)+len(b) > 64 {
			return
		}
		if got, want := upperEqual(a, b), refUpperEqual(a, b); got != want {
			t.Fatalf("upperEqual(%q, %q) = %v, want %v", a, b, got, want)
		}
		typ := models.TokenTypeIdentifier
		want := refTokenKey(models.Token{Type: typ, Value: a}) == refTokenKey(models.Token{Type: typ, Value: b})
		if got := tokenKeyEqual(typ, a, typ, b); got != want {
			t.Fatalf("tokenKeyEqual(%q, %q) = %v, want %v", a, b, got, want)
		}
		ha, sa := tokenKeyHash(typ, a)
		hb, _ := tokenKeyHash(typ, b)
		if want && ha != hb {
			t.Fatalf("tokenKeyHash(%q) != tokenKeyHash(%q) for equal keys", a, b)
		}
		if sa != strings.Contains(refTokenKey(models.Token{Type: typ, Value: a}), "\x01") {
			t.Fatalf("tokenKeyHash(%q) separator = %v", a, sa)
		}
	})
}

// TestInnerCommentsMatchesSplit requires the prefix split of the comments of
// a statement to equal the filtering split, in and out of source order.
func TestInnerCommentsMatchesSplit(t *testing.T) {
	at := func(line, col int) models.Location { return models.Location{Line: line, Column: col} }
	c := func(line, col int, text string) models.Comment {
		return models.Comment{Text: text, Start: at(line, col), End: at(line, col+len(text))}
	}
	end := at(3, 10)
	lists := [][]models.Comment{
		nil,
		{c(1, 1, "a")},
		{c(4, 1, "z")},
		{c(1, 1, "a"), c(2, 5, "b"), c(3, 10, "c"), c(5, 1, "d")},
		{c(1, 1, "a"), c(3, 9, "b")},
		{c(3, 10, "c"), c(1, 1, "a")},
		{c(1, 1, "a"), c(4, 1, "z"), c(2, 2, "b"), c(6, 1, "y")},
	}
	for _, l := range lists {
		gw, ga := innerComments(l, end)
		ww, wa := splitInner(l, end)
		if fmt.Sprint(gw) != fmt.Sprint(ww) || fmt.Sprint(ga) != fmt.Sprint(wa) || (gw == nil) != (ww == nil) || (ga == nil) != (wa == nil) {
			t.Errorf("innerComments(%v) = %v, %v; want %v, %v", l, gw, ga, ww, wa)
		}
	}
}

// TestPlaceInnerManyComments formats a statement with more comments than
// innerGroupComments, which takes the grouped lookup, and requires every
// comment back next to its token.
func TestPlaceInnerManyComments(t *testing.T) {
	var b strings.Builder
	b.WriteString("SELECT")
	for i := 0; i < 2*innerGroupComments; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, " c%d /* n%d */", i%5, i)
	}
	b.WriteString(" FROM t -- last\nWHERE a = 1")
	out, err := New(Options{Dialect: "postgresql"}).Format(b.String())
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	for i := 0; i < 2*innerGroupComments; i++ {
		if want := fmt.Sprintf("c%d /* n%d */", i%5, i); !strings.Contains(out, want) {
			t.Errorf("%q not kept next to its column:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "t -- last\n") {
		t.Errorf("line comment not kept after FROM t:\n%s", out)
	}
}

// TestCommentsNextToAlias checks comments beside an alias whose AS the renderer
// writes or leaves out.
func TestCommentsNextToAlias(t *testing.T) {
	for _, tc := range []struct{ sql, want string }{
		{"SELECT * FROM /* c */ t AS u", "SELECT * FROM /* c */ t u"},
		{"SELECT * FROM t /* c */ AS u", "SELECT * FROM t /* c */ u"},
		{"SELECT * FROM t AS /* c */ u", "SELECT * FROM t /* c */ u"},
		{"SELECT * FROM t -- c\nAS u", "SELECT * FROM t -- c\nu"},
		{"SELECT * FROM a JOIN /* c */ b /* d */ AS x ON y", "SELECT * FROM a INNER JOIN /* c */ b /* d */ x ON y"},
		{"SELECT * FROM (SELECT 1) /* c */ AS x", "SELECT * FROM (SELECT 1) /* c */ x"},
		{"SELECT /* c */ a b FROM t", "SELECT /* c */ a AS b FROM t"},
		{"SELECT a /* c */ AS b FROM t", "SELECT a /* c */ AS b FROM t"},
		{"SELECT * FROM t AS u /* c */ WHERE a", "SELECT * FROM t u /* c */ WHERE a"},
	} {
		out, err := New(Options{Dialect: "postgresql", Compact: true}).Format(tc.sql)
		if err != nil || out != tc.want {
			t.Errorf("%q:\n got %q, %v\nwant %q", tc.sql, out, err, tc.want)
		}
	}
}

// TestInnerMatcherRepeatedPair matches statements made of one pair repeated
// many times (every token of them asked about, as when each carries a
// comment) against the reference, with equal and unequal counts on both
// sides, so the grouped matcher resolves a large group.
func TestInnerMatcherRepeatedPair(t *testing.T) {
	tok := func(v string) models.TokenWithSpan {
		return models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeIdentifier, Value: v}}
	}
	build := func(n int, upper bool) ([]models.TokenWithSpan, []renderedToken) {
		var src []models.TokenWithSpan
		var rt []renderedToken
		for i := 0; i < n; i++ {
			src = append(src, tok("a"), tok("b"))
			v1, v2 := "a", "b"
			if upper {
				v1, v2 = "A", "B"
			}
			rt = append(rt, renderedToken{typ: models.TokenTypeIdentifier, value: v1}, renderedToken{typ: models.TokenTypeIdentifier, value: v2})
		}
		return src, rt
	}
	for _, n := range []int{1, 40, 500} {
		src, rt := build(n, true)
		if matched, err := innerMatchDiff(src, rt); err != nil || matched != 2*len(src) {
			t.Errorf("n=%d equal counts: matched %d of %d lookups, err %v", n, matched, 2*len(src), err)
		}
		if _, err := innerMatchDiff(src, rt[:len(rt)-2]); err != nil {
			t.Errorf("n=%d fewer rendered: %v", n, err)
		}
		if _, err := innerMatchDiff(src[:len(src)-2], rt); err != nil {
			t.Errorf("n=%d fewer source: %v", n, err)
		}
	}
}
