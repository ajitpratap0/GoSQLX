// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"math"
	"strings"
	"sync"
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
	return RestoreSourceCaseWithSyntax(out, src, dialect, 0)
}

// RestoreSourceCaseWithSyntax is RestoreSourceCase for a source that was
// tokenized with host besides dialect.
func RestoreSourceCaseWithSyntax(out string, src []models.TokenWithSpan, dialect string, host models.HostSyntax) string {
	// Usual case: few source words, all already spelled as in out. Check
	// that without building the word map, so formatting allocates nothing
	// here.
	var few fewWords
	if few.collect(src) {
		if few.n == 0 || !few.mayDiffer(out) {
			return out
		}
		return few.restore(out, src, dialect, host)
	}
	words := sourceWords(src)
	if len(words) == 0 || !caseMayDiffer(out, words) {
		return out
	}
	next := make(map[string]int, len(words))
	return restoreSpellings(out, dialect, host, func(v string) (string, bool) {
		key := strings.ToUpper(v)
		spellings := words[key]
		n := next[key]
		if n >= len(spellings) {
			return "", false
		}
		next[key] = n + 1
		return spellings[n], true
	})
}

// restoreSpellings tokenizes out and gives each name occurrence of out the
// spelling spelling returns for it, in order: the n-th call for a word
// equal to it ignoring case returns the n-th source spelling of that word,
// and false once there is none.
func restoreSpellings(out, dialect string, host models.HostSyntax, spelling func(v string) (string, bool)) string {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if d, err := keywords.ResolveDialect(dialect); err == nil && d != "" {
		tkz.SetDialect(d)
	}
	tkz.SetHostSyntax(host)
	toks, err := tokscratch.String(tkz, out)
	if err != nil {
		return out
	}
	var b strings.Builder
	last := 0
	lineStart, line := 0, 1
	for i := range toks {
		if !nameOccurrence(toks, i) {
			continue
		}
		t := toks[i]
		want, ok := spelling(t.Token.Value)
		if !ok || want == t.Token.Value || t.Token.Quote != 0 {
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

// nameOccurrence reports whether toks[i] is a word whose case the
// fingerprint keeps or a delimited name (an identifier token written in double
// quotes, backticks or brackets). The first is an unquoted word that is not a
// keyword (a name, a function name, or a word with its own token type such as
// SHOW), or a keyword written as part of a dotted name.
func nameOccurrence(toks []models.TokenWithSpan, i int) bool {
	return nameShape(toks, i) && hasLetter(toks[i].Token.Value)
}

// nameShape is nameOccurrence without the check that the value has a letter:
// its token type, quotes and neighbours allow a name occurrence.
func nameShape(toks []models.TokenWithSpan, i int) bool {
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
	// A double-quoted name lexes as a double-quoted string token.
	return (t.Quote == '"' || t.Quote == '`' || t.Quote == '[') &&
		(typ == models.TokenTypeDoubleQuotedString ||
			!(typ >= models.TokenRangeStringStart && typ < models.TokenRangeStringEnd))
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

// smallWordSet is the most distinct source spellings fewWords holds.
const smallWordSet = 64

// fewSlots is the size of the fewWords hash table: a power of two at least
// twice smallWordSet, so probe chains stay short.
const fewSlots = 128

// fewWords is a small set of the case-significant ASCII spellings of the
// source, hashed ignoring case, so that the common check (every word of the
// output already has its source spelling) is linear in the output and does
// not allocate. It holds token indexes, not strings, so that it is cheap to
// clear; the token values are only read before the output is tokenized.
type fewWords struct {
	src   []models.TokenWithSpan
	words [smallWordSet]uint16 // indexes into src
	n     int
	slots [fewSlots]uint8 // index+1 into words; 0 is empty
}

// wordClasses is what the map of sourceWords holds, built from a fewWords
// when a word may differ: the spellings grouped by their upper-case form
// (classes) and, per class, the source order of its occurrences.
//
// A wordClasses comes from wordClassesPool, so that its arrays (about 2 KB)
// are not zeroed for every call; only the entries below the set size and
// classes are read, and release clears those. The set itself is passed to
// the methods that need it rather than kept, so it does not escape.
type wordClasses struct {
	n       int                  // the size of the set classified
	spell   [smallWordSet]string // the words, read before src may change
	hashes  [smallWordSet]uint32 // foldHash of each word
	class   [smallWordSet]uint8  // class of each word
	first   [smallWordSet]uint8  // a word of each class
	multi   [smallWordSet]bool   // the class has more than one spelling
	classes int

	// Set by order: occ lists the source occurrences in order and cur is
	// the next one of each class to hand out (-1 when none is left).
	occ []occurrence
	cur [smallWordSet]int32
}

// occurrence is a source occurrence of a word of a wordClasses: the word
// and the next occurrence of its class (-1 for none).
type occurrence struct {
	word uint8
	next int32
}

// restore is RestoreSourceCase once mayDiffer has found a word that may
// differ: the decisions of the map path, from the set already built.
func (f *fewWords) restore(out string, src []models.TokenWithSpan, dialect string, host models.HostSyntax) string {
	wc := getWordClasses()
	defer wc.release()
	wc.classify(f)
	if !wc.caseMayDiffer(f, out) {
		return out
	}
	wc.order(f, src)
	return restoreSpellings(out, dialect, host, func(v string) (string, bool) { return wc.next(f, v) })
}

// maxPooledOccurrences is the largest occ capacity a wordClasses keeps when
// it goes back to the pool.
const maxPooledOccurrences = 1 << 12

var wordClassesPool = sync.Pool{New: func() any { return new(wordClasses) }}

// getWordClasses returns an empty wordClasses.
func getWordClasses() *wordClasses {
	wc, ok := wordClassesPool.Get().(*wordClasses)
	if !ok {
		wc = new(wordClasses)
	}
	return wc
}

// release resets the entries wc used, dropping its references to the
// source, and puts it back in the pool.
func (wc *wordClasses) release() {
	clear(wc.spell[:wc.n])
	clear(wc.multi[:wc.classes])
	wc.n, wc.classes = 0, 0
	if cap(wc.occ) > maxPooledOccurrences {
		wc.occ = nil
	}
	wc.occ = wc.occ[:0]
	wordClassesPool.Put(wc)
}

// word returns the k-th spelling of the set.
func (f *fewWords) word(k int) string {
	return f.src[f.words[k]].Token.Value
}

// collect adds the case-significant source words of src and reports false
// when there are more than smallWordSet distinct spellings or one is not
// ASCII (case folding of other letters is left to caseMayDiffer).
func (f *fewWords) collect(src []models.TokenWithSpan) bool {
	if len(src) > math.MaxUint16+1 {
		return false
	}
	f.src = src
	prevPeriod := false
	for i := range src {
		t := &src[i].Token
		typ := t.Type
		isPeriod := typ == models.TokenTypePeriod
		afterPeriod := prevPeriod
		prevPeriod = isPeriod
		// nameShape, with the common rejections first and the neighbour
		// before tracked while walking. A '.' passes nameShape but has no
		// letter, so it is rejected here too.
		if t.Quote == 0 {
			if typ.IsKeyword() {
				if !afterPeriod && (i+1 >= len(src) || src[i+1].Token.Type != models.TokenTypePeriod) {
					continue
				}
			} else if typ == models.TokenTypeNumber || isPeriod ||
				(typ >= models.TokenRangeStringStart && typ < models.TokenRangeStringEnd) {
				continue
			}
		} else if !nameShape(src, i) {
			continue
		}
		// One pass: the letter check of nameOccurrence, the ASCII check
		// and the FNV-1a hash of the ASCII upper-case form.
		v := t.Value
		h := uint32(fnvOffset)
		var high, letter byte
		for j := 0; j < len(v); j++ {
			c := v[j]
			high |= c
			letter |= asciiLetter[c]
			h = (h ^ uint32(asciiUpper[c])) * fnvPrime
		}
		if high >= utf8.RuneSelf {
			return false
		}
		if letter != 0 && !f.addHashed(i, h) {
			return false
		}
	}
	return true
}

// addHashed inserts the spelling of token f.src[i], whose hash is h,
// unless it is already present, and reports false when the set is full.
func (f *fewWords) addHashed(i int, h uint32) bool {
	v := f.src[i].Token.Value
	for s := h & (fewSlots - 1); ; s = (s + 1) & (fewSlots - 1) {
		k := int(f.slots[s]) - 1
		if k < 0 {
			if f.n == smallWordSet {
				return false
			}
			f.words[f.n] = uint16(i)
			f.n++
			f.slots[s] = uint8(f.n)
			return true
		}
		if f.word(k) == v {
			return true
		}
	}
}

// mayDiffer reports whether a word of out equals a source spelling ignoring
// case but not exactly. A word of out that is not ASCII counts as differing,
// so the full check decides it. Like caseMayDiffer it scans words lexically,
// strings and comments included, so it can only over-report.
func (f *fewWords) mayDiffer(out string) bool {
	for i := 0; i < len(out); {
		if wordFold[out[i]] == 0 {
			i++
			continue
		}
		// Hash the word as collect does while finding its end.
		start := i
		h, prime := uint32(fnvOffset), uint32(fnvPrime)
		var high byte // OR of the bytes: >= utf8.RuneSelf when not ASCII
		for ; i < len(out); i++ {
			c := wordFold[out[i]]
			if c == 0 {
				break
			}
			high |= c
			h = (h ^ uint32(c)) * prime
		}
		if high >= utf8.RuneSelf {
			return true
		}
		w := out[start:i]
		for h &= fewSlots - 1; f.slots[h] != 0; h = (h + 1) & (fewSlots - 1) {
			if v := f.word(int(f.slots[h]) - 1); len(v) == len(w) && v != w && strings.EqualFold(v, w) {
				return true
			}
		}
	}
	return false
}

// foldHash is the hash collect gives an ASCII word: FNV-1a of its ASCII
// upper-case form.
func foldHash(v string) uint32 {
	h := uint32(fnvOffset)
	for j := 0; j < len(v); j++ {
		h = (h ^ uint32(asciiUpper[v[j]])) * fnvPrime
	}
	return h
}

// classify copies the spellings out of src and groups them by upper-case
// form: spellings equal ignoring ASCII case share a class (they share a
// hash too, which is checked first).
func (wc *wordClasses) classify(f *fewWords) {
	wc.n = f.n
	for k := 0; k < f.n; k++ {
		wc.spell[k] = f.word(k)
		wc.hashes[k] = foldHash(wc.spell[k])
		c := wc.classes
		for j := 0; j < k; j++ {
			if wc.hashes[j] == wc.hashes[k] && strings.EqualFold(wc.spell[j], wc.spell[k]) {
				c = int(wc.class[j])
				break
			}
		}
		if c == wc.classes {
			wc.first[c] = uint8(k)
			wc.classes++
		} else {
			wc.multi[c] = true
		}
		wc.class[k] = uint8(c)
	}
}

// classOf returns the class whose upper-case form is strings.ToUpper(v), or
// -1. The classes are ASCII, so a word that is not ASCII matches one only
// through its Unicode upper-case form (as "ſ" upper-cases to "S").
func (wc *wordClasses) classOf(f *fewWords, v string) int {
	if !isASCII(v) {
		v = strings.ToUpper(v)
		if !isASCII(v) {
			return -1
		}
	}
	h := foldHash(v)
	for s := h & (fewSlots - 1); f.slots[s] != 0; s = (s + 1) & (fewSlots - 1) {
		k := int(f.slots[s]) - 1
		if wc.hashes[k] == h && len(wc.spell[k]) == len(v) && strings.EqualFold(wc.spell[k], v) {
			return int(wc.class[k])
		}
	}
	return -1
}

// caseMayDiffer is the package caseMayDiffer for the classes: whether a word
// of out has a class with a spelling other than the word itself.
func (wc *wordClasses) caseMayDiffer(f *fewWords, out string) bool {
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
		if c := wc.classOf(f, w); c >= 0 && (wc.multi[c] || wc.spell[wc.first[c]] != w) {
			return true
		}
	}
	return false
}

// order records the source occurrences of each class in order, as the
// spelling lists of sourceWords do.
func (wc *wordClasses) order(f *fewWords, src []models.TokenWithSpan) {
	var tail [smallWordSet]int32
	for c := 0; c < wc.classes; c++ {
		wc.cur[c], tail[c] = -1, -1
	}
	for i := range src {
		if !nameOccurrence(src, i) {
			continue
		}
		k := wc.find(f, src[i].Token.Value)
		if k < 0 {
			continue
		}
		if cap(wc.occ) == 0 {
			wc.occ = make([]occurrence, 0, len(src)-i)
		}
		j := int32(len(wc.occ))
		wc.occ = append(wc.occ, occurrence{word: uint8(k), next: -1})
		c := wc.class[k]
		if tail[c] < 0 {
			wc.cur[c] = j
		} else {
			wc.occ[tail[c]].next = j
		}
		tail[c] = j
	}
}

// find returns the index of spelling v, or -1.
func (wc *wordClasses) find(f *fewWords, v string) int {
	h := foldHash(v)
	for s := h & (fewSlots - 1); f.slots[s] != 0; s = (s + 1) & (fewSlots - 1) {
		k := int(f.slots[s]) - 1
		if wc.hashes[k] == h && wc.spell[k] == v {
			return k
		}
	}
	return -1
}

// next returns the source spelling for the next occurrence of v in the
// output: the next source occurrence of its class, or false when the
// class has none left or v has no class.
func (wc *wordClasses) next(f *fewWords, v string) (string, bool) {
	c := wc.classOf(f, v)
	if c < 0 {
		return "", false
	}
	j := wc.cur[c]
	if j < 0 {
		return "", false
	}
	wc.cur[c] = wc.occ[j].next
	return wc.spell[wc.occ[j].word], true
}

const (
	fnvOffset = 2166136261
	fnvPrime  = 16777619
)

// asciiUpper maps each byte to its ASCII upper-case form (other bytes to
// themselves); asciiLetter is 1 for the ASCII letters and 0 for every other
// byte.
var asciiUpper, asciiLetter = func() (u, l [256]byte) {
	for c := 0; c < 256; c++ {
		u[c] = byte(c)
		if 'a' <= c && c <= 'z' {
			u[c] = byte(c) - ('a' - 'A')
		}
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' {
			l[c] = 1
		}
	}
	return u, l
}()

// wordFold maps each byte that can be part of a word (see wordByte) to its
// ASCII upper-case form, or to itself, and every other byte to 0.
var wordFold = func() (t [256]byte) {
	for c := 0; c < 256; c++ {
		if wordByte(byte(c)) {
			t[c] = byte(c)
			if 'a' <= c && c <= 'z' {
				t[c] = byte(c) - ('a' - 'A')
			}
		}
	}
	return t
}()

// caseMayDiffer reports whether out holds a word that equals a source word
// ignoring case but is not its source spelling, or a word the source spells
// in more than one way. It scans words
// lexically, strings and comments included, so it can only over-report.
func caseMayDiffer(out string, words map[string][]string) bool {
	// The words the source spells more than one way, found in one pass: a
	// word repeated n times in both texts would otherwise cost n*n compares.
	// Nil, so free, in the usual case.
	var mixed map[string]bool
	for k, spellings := range words {
		for _, s := range spellings[1:] {
			if s != spellings[0] {
				if mixed == nil {
					mixed = make(map[string]bool)
				}
				mixed[k] = true
				break
			}
		}
	}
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
		var several bool
		if len(w) <= len(buf) && isASCII(w) {
			k := buf[:len(w)]
			for n := 0; n < len(w); n++ {
				c := w[n]
				if 'a' <= c && c <= 'z' {
					c -= 'a' - 'A'
				}
				k[n] = c
			}
			spellings, several = words[string(k)], mixed[string(k)]
		} else {
			key := strings.ToUpper(w)
			spellings, several = words[key], mixed[key]
		}
		// A word spelled more than one way in the source needs the
		// positional pairing of the full pass.
		if len(spellings) != 0 && (several || spellings[0] != w) {
			return true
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
