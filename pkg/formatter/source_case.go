// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// RestoreSourceCase gives every word of the formatted SQL out whose case can
// matter the spelling it has in the source tokens src: an unquoted name, a
// function name, or any other word the dialect's tokenizer does not read as
// a keyword (SHOW, RETURNING and ROW_NUMBER in most dialects), and a keyword
// used as part of a dotted name. Identifier case is significant in some
// engines (MySQL table names, ClickHouse functions), so the fingerprint keeps
// it and keyword case options apply to keywords only. The renderer writes such
// words in a canonical case, so the source spelling is put back here.
//
// The n-th such word of out takes the spelling of the n-th word of src that is
// equal to it ignoring case. Delimited names count as occurrences on both
// sides, so a name the renderer wrote bare ("T" in SQL Server, where the
// delimiters do not matter) keeps its place in the pairing; a delimited word
// of out is never changed. Words the renderer added keep their spelling. out
// is returned unchanged when nothing differs, without tokenizing it.
func RestoreSourceCase(out string, src []models.TokenWithSpan, dialect string) string {
	// Usual case: few source words, all already spelled as in out. Check
	// that without building the word map, so formatting allocates nothing
	// here.
	var small [smallWordSet]string
	if few, ok := fewSourceWords(src, small[:0]); ok {
		if len(few) == 0 || !caseMayDifferFew(out, few) {
			return out
		}
	}
	words := sourceWords(src)
	if len(words) == 0 || !caseMayDiffer(out, words) {
		return out
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if d, err := keywords.ResolveDialect(dialect); err == nil && d != "" {
		tkz.SetDialect(d)
	}
	toks, err := tokscratch.String(tkz, out)
	if err != nil {
		return out
	}
	next := make(map[string]int, len(words))
	var b strings.Builder
	last := 0
	lineStart, line := 0, 1
	for i := range toks {
		if !nameOccurrence(toks, i) {
			continue
		}
		t := toks[i]
		key := strings.ToUpper(t.Token.Value)
		spellings := words[key]
		n := next[key]
		if n >= len(spellings) {
			continue
		}
		next[key] = n + 1
		want := spellings[n]
		if want == t.Token.Value || t.Token.Quote != 0 {
			continue
		}
		for line < t.Start.Line && lineStart < len(out) {
			if out[lineStart] == '\n' {
				line++
			}
			lineStart++
		}
		start := lineStart + t.Start.Column - 1
		end := start + len(t.Token.Value)
		if start < last || end > len(out) || out[start:end] != t.Token.Value {
			// Not the source text of the token (it was decoded): leave it.
			continue
		}
		if b.Len() == 0 {
			b.Grow(len(out))
		}
		b.WriteString(out[last:start])
		b.WriteString(want)
		last = end
	}
	if last == 0 {
		return out
	}
	b.WriteString(out[last:])
	return b.String()
}

// caseSignificant reports whether the fingerprint keeps the case of toks[i]:
// an unquoted word that is not a keyword (a name, a function name, or a word
// with its own token type such as SHOW), or a keyword written as part of a
// dotted name.
func caseSignificant(toks []models.TokenWithSpan, i int) bool {
	t := toks[i].Token
	if t.Quote != 0 || !hasLetter(t.Value) {
		return false
	}
	if t.Type.IsKeyword() {
		return (i > 0 && toks[i-1].Token.Type == models.TokenTypePeriod) ||
			(i+1 < len(toks) && toks[i+1].Token.Type == models.TokenTypePeriod)
	}
	typ := t.Type
	return typ != models.TokenTypeNumber &&
		!(typ >= models.TokenRangeStringStart && typ < models.TokenRangeStringEnd)
}

// nameOccurrence reports whether toks[i] is a case-significant word or a
// delimited name (an identifier token written in double quotes, backticks or
// brackets).
func nameOccurrence(toks []models.TokenWithSpan, i int) bool {
	t := &toks[i].Token
	if t.Quote == 0 {
		return caseSignificant(toks, i)
	}
	// A double-quoted name lexes as a double-quoted string token.
	return (t.Quote == '"' || t.Quote == '`' || t.Quote == '[') && hasLetter(t.Value) &&
		(t.Type == models.TokenTypeDoubleQuotedString ||
			!(t.Type >= models.TokenRangeStringStart && t.Type < models.TokenRangeStringEnd))
}

// hasLetter reports whether s may hold a cased letter: an ASCII letter or any
// non-ASCII character.
func hasLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// sourceWords maps each case-significant source word, uppercased, to its
// spellings in source order. Words without letters are skipped.
func sourceWords(src []models.TokenWithSpan) map[string][]string {
	var words map[string][]string
	for i := range src {
		if !nameOccurrence(src, i) {
			continue
		}
		v := src[i].Token.Value
		key := strings.ToUpper(v)
		if words == nil {
			words = make(map[string][]string)
		}
		// Clone: tokenizer values can share a scratch buffer.
		words[key] = append(words[key], strings.Clone(v))
	}
	return words
}

// smallWordSet is the most source words fewSourceWords collects.
const smallWordSet = 64

// fewSourceWords appends the case-significant source words of src to dst,
// which has room for smallWordSet of them, and reports false when there are
// more or one is not ASCII (case folding of other letters is left to
// caseMayDiffer). The values are not cloned: they are only read before out
// is tokenized.
func fewSourceWords(src []models.TokenWithSpan, dst []string) ([]string, bool) {
	for i := range src {
		if !nameOccurrence(src, i) {
			continue
		}
		v := src[i].Token.Value
		if len(dst) == cap(dst) || !isASCII(v) {
			return dst, false
		}
		dst = append(dst, v)
	}
	return dst, true
}

// caseMayDifferFew is caseMayDiffer for a short list of source words: it
// reports whether a word of out equals one of them ignoring case but not
// exactly. A word of out that is not ASCII counts as differing, so the full
// check decides it.
func caseMayDifferFew(out string, few []string) bool {
	for i := 0; i < len(out); {
		if !wordByte(out[i]) {
			i++
			continue
		}
		j := i
		for j < len(out) && wordByte(out[j]) {
			j++
		}
		w := out[i:j]
		i = j
		if !isASCII(w) {
			return true
		}
		for _, s := range few {
			if len(s) == len(w) && s != w && strings.EqualFold(s, w) {
				return true
			}
		}
	}
	return false
}

// caseMayDiffer reports whether out holds a word that equals a source word
// ignoring case but is not its source spelling, or a word the source spells
// in more than one way. It scans words
// lexically, strings and comments included, so it can only over-report.
func caseMayDiffer(out string, words map[string][]string) bool {
	var buf [64]byte
	for i := 0; i < len(out); {
		if !wordByte(out[i]) {
			i++
			continue
		}
		j := i
		for j < len(out) && wordByte(out[j]) {
			j++
		}
		w := out[i:j]
		i = j
		var spellings []string
		if len(w) <= len(buf) && isASCII(w) {
			k := buf[:len(w)]
			for n := 0; n < len(w); n++ {
				c := w[n]
				if 'a' <= c && c <= 'z' {
					c -= 'a' - 'A'
				}
				k[n] = c
			}
			spellings = words[string(k)]
		} else {
			spellings = words[strings.ToUpper(w)]
		}
		if len(spellings) == 0 {
			continue
		}
		// A word spelled more than one way in the source needs the
		// positional pairing of the full pass.
		for _, s := range spellings {
			if s != w {
				return true
			}
		}
	}
	return false
}

// wordByte reports whether c can be part of a word: ASCII letters, digits,
// '_', '$', '@', '#' and any byte of a multi-byte UTF-8 character.
func wordByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '_' || c == '$' || c == '@' || c == '#' || c >= utf8.RuneSelf
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
