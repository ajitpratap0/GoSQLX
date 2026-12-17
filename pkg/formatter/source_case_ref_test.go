// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"math"
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// refRestoreSourceCase is RestoreSourceCase as of v1.19 before the word
// classes (#1052), kept verbatim as the reference the current code must
// match byte for byte.
func refRestoreSourceCase(out string, src []models.TokenWithSpan, dialect string) string {
	var few refFewWords
	if few.collect(src) {
		if few.n == 0 || !few.mayDiffer(out) {
			return out
		}
	}
	words := refSourceWords(src)
	if len(words) == 0 || !refCaseMayDiffer(out, words) {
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
		if !refNameOccurrence(toks, i) {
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

func refNameOccurrence(toks []models.TokenWithSpan, i int) bool {
	return refNameShape(toks, i) && refHasLetter(toks[i].Token.Value)
}

func refNameShape(toks []models.TokenWithSpan, i int) bool {
	t := &toks[i].Token
	typ := t.Type
	if t.Quote == 0 {
		if typ.IsKeyword() {
			return (i > 0 && toks[i-1].Token.Type == models.TokenTypePeriod) ||
				(i+1 < len(toks) && toks[i+1].Token.Type == models.TokenTypePeriod)
		}
		return typ != models.TokenTypeNumber &&
			!(typ >= models.TokenRangeStringStart && typ < models.TokenRangeStringEnd)
	}
	return (t.Quote == '"' || t.Quote == '`' || t.Quote == '[') &&
		(typ == models.TokenTypeDoubleQuotedString ||
			!(typ >= models.TokenRangeStringStart && typ < models.TokenRangeStringEnd))
}

func refHasLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

func refSourceWords(src []models.TokenWithSpan) map[string][]string {
	var words map[string][]string
	for i := range src {
		if !refNameOccurrence(src, i) {
			continue
		}
		v := src[i].Token.Value
		key := strings.ToUpper(v)
		if words == nil {
			words = make(map[string][]string)
		}
		words[key] = append(words[key], strings.Clone(v))
	}
	return words
}

const refSmallWordSet = 64

const refFewSlots = 128

type refFewWords struct {
	src   []models.TokenWithSpan
	words [refSmallWordSet]uint16 // indexes into src
	n     int
	slots [refFewSlots]uint8 // index+1 into words; 0 is empty
}

func (f *refFewWords) word(k int) string {
	return f.src[f.words[k]].Token.Value
}

func (f *refFewWords) collect(src []models.TokenWithSpan) bool {
	if len(src) > math.MaxUint16+1 {
		return false
	}
	f.src = src
	for i := range src {
		if !refNameShape(src, i) {
			continue
		}
		v := src[i].Token.Value
		h := uint32(refFnvOffset)
		letter := false
		for j := 0; j < len(v); j++ {
			c := v[j]
			switch {
			case c >= utf8.RuneSelf:
				return false
			case 'a' <= c && c <= 'z':
				c -= 'a' - 'A'
				letter = true
			case 'A' <= c && c <= 'Z':
				letter = true
			}
			h = (h ^ uint32(c)) * refFnvPrime
		}
		if letter && !f.addHashed(i, h) {
			return false
		}
	}
	return true
}

func (f *refFewWords) addHashed(i int, h uint32) bool {
	v := f.src[i].Token.Value
	for h &= refFewSlots - 1; ; h = (h + 1) & (refFewSlots - 1) {
		k := f.slots[h]
		if k == 0 {
			if f.n == refSmallWordSet {
				return false
			}
			f.words[f.n] = uint16(i)
			f.n++
			f.slots[h] = uint8(f.n)
			return true
		}
		if f.word(int(k)-1) == v {
			return true
		}
	}
}

func (f *refFewWords) mayDiffer(out string) bool {
	for i := 0; i < len(out); {
		if refWordFold[out[i]] == 0 {
			i++
			continue
		}
		start := i
		h := uint32(refFnvOffset)
		ascii := true
		for ; i < len(out); i++ {
			c := refWordFold[out[i]]
			if c == 0 {
				break
			}
			ascii = ascii && c < utf8.RuneSelf
			h = (h ^ uint32(c)) * refFnvPrime
		}
		if !ascii {
			return true
		}
		w := out[start:i]
		for h &= refFewSlots - 1; f.slots[h] != 0; h = (h + 1) & (refFewSlots - 1) {
			s := f.word(int(f.slots[h]) - 1)
			if len(s) == len(w) && s != w && strings.EqualFold(s, w) {
				return true
			}
		}
	}
	return false
}

const (
	refFnvOffset = 2166136261
	refFnvPrime  = 16777619
)

var refWordFold = func() (t [256]byte) {
	for c := 0; c < 256; c++ {
		if refWordByte(byte(c)) {
			t[c] = byte(c)
			if 'a' <= c && c <= 'z' {
				t[c] = byte(c) - ('a' - 'A')
			}
		}
	}
	return t
}()

func refCaseMayDiffer(out string, words map[string][]string) bool {
	var buf [64]byte
	for i := 0; i < len(out); {
		if !refWordByte(out[i]) {
			i++
			continue
		}
		j := i
		for j < len(out) && refWordByte(out[j]) {
			j++
		}
		w := out[i:j]
		i = j
		var spellings []string
		if len(w) <= len(buf) && refIsASCII(w) {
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
		for _, s := range spellings {
			if s != w {
				return true
			}
		}
	}
	return false
}

func refWordByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '_' || c == '$' || c == '@' || c == '#' || c >= utf8.RuneSelf
}

func refIsASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
