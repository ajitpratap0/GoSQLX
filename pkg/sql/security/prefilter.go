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

package security

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// compiledPattern pairs a regex with its necessary-condition CNF literal filter.
// Each clause requires at least one lowercase ASCII substring. The matcher fills
// filter once at initialization; cnf is retained for diagnostics and tests.
// Scanner patterns also carry word, the hand-written matcher ScanSQL runs; re
// stays the reference that the unfiltered test path and the equivalence tests
// compare it with.
type compiledPattern struct {
	re     *regexp.Regexp
	cnf    [][]string
	filter litFilter
	word   wordVerifier
}

func compilePattern(expr string) compiledPattern {
	return compiledPattern{re: regexp.MustCompile(expr), cnf: requiredLiterals(expr)}
}

// wordTail is the shape that follows the leading word of a scanner pattern.
type wordTail uint8

const (
	tailBoundary  wordTail = iota // (?i)\bW\b
	tailParen                     // (?i)\bW[\s\v]*\(
	tailWord                      // (?i)\bW[\s\v]+W2\b
	tailNamedWord                 // (?i)\bW[\s\v]+\w+[\s\v]+W2\b
)

// wordVerifier matches (?i)\bword<tail> exactly as Go's regexp does: \b and
// \w are ASCII, (?i) also folds U+017F with s and U+212A with k, and [\s\v]
// is isSpaceByte. word and word2 are lowercase ASCII.
type wordVerifier struct {
	word, word2 string
	tail        wordTail
}

// wordPattern compiles (?i)\bword<tail> and its verifier from one description,
// so the reference regex and the hand-written matcher cannot drift apart. word
// and word2 keep their spelling in the expression.
func wordPattern(tail wordTail, word, word2 string) compiledPattern {
	expr := `(?i)\b` + regexp.QuoteMeta(word)
	switch tail {
	case tailBoundary:
		expr += `\b`
	case tailParen:
		expr += `[\s\v]*\(`
	case tailWord:
		expr += `[\s\v]+` + regexp.QuoteMeta(word2) + `\b`
	case tailNamedWord:
		expr += `[\s\v]+\w+[\s\v]+` + regexp.QuoteMeta(word2) + `\b`
	}
	p := compilePattern(expr)
	p.word = wordVerifier{word: strings.ToLower(word), word2: strings.ToLower(word2), tail: tail}
	if !p.word.valid() {
		panic("security: invalid word pattern " + expr)
	}
	return p
}

// valid reports whether the verifier's words fit its matcher: nonempty words
// of lowercase ASCII letters, digits, '_' and '.', with word2 only where the
// tail uses it. Words start with a word character to keep the regex and
// verifier spellings in lockstep.
func (v wordVerifier) valid() bool {
	ok := func(w string) bool {
		if w == "" || !isWordByte(w[0]) {
			return false
		}
		for i := 0; i < len(w); i++ {
			c := w[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.') {
				return false
			}
		}
		return true
	}
	if v.tail == tailWord || v.tail == tailNamedWord {
		return ok(v.word) && ok(v.word2)
	}
	return ok(v.word) && v.word2 == ""
}

// Non-ASCII runes in the simple-fold orbit of an ASCII letter; (?i) matches
// them for the letter and \w (under (?i)) matches them as word characters.
const (
	foldLongS  = "\u017f" // s
	foldKelvin = "\u212a" // k
)

// isWordByte reports whether c is an ASCII word character, the class that \b
// and \w test. A non-ASCII byte belongs to a non-ASCII rune or to an invalid
// sequence, and neither is a word character, so one byte decides \b.
func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// atWordBoundary reports whether \b holds at byte offset i of s.
func atWordBoundary(s string, i int) bool {
	before := i > 0 && isWordByte(s[i-1])
	after := i < len(s) && isWordByte(s[i])
	return before != after
}

// foldedWordStart returns where w starts in s when it ends at end, matching each
// letter as (?i) does.
func foldedWordStart(s string, end int, w string) (int, bool) {
	for k := len(w) - 1; k >= 0; k-- {
		c := w[k]
		switch {
		case end > 0 && lowerASCII(s[end-1]) == c:
			end--
		case c == 's' && strings.HasSuffix(s[:end], foldLongS):
			end -= len(foldLongS)
		case c == 'k' && strings.HasSuffix(s[:end], foldKelvin):
			end -= len(foldKelvin)
		default:
			return 0, false
		}
	}
	return end, true
}

// foldedWordEnd returns where w ends in s when it starts at i, matching each
// letter as (?i) does.
func foldedWordEnd(s string, i int, w string) (int, bool) {
	for k := 0; k < len(w); k++ {
		c := w[k]
		switch {
		case i < len(s) && lowerASCII(s[i]) == c:
			i++
		case c == 's' && strings.HasPrefix(s[i:], foldLongS):
			i += len(foldLongS)
		case c == 'k' && strings.HasPrefix(s[i:], foldKelvin):
			i += len(foldKelvin)
		default:
			return 0, false
		}
	}
	return i, true
}

// skipSpace returns the offset of the first byte at or after i outside [\s\v].
func skipSpace(s string, i int) int {
	for i < len(s) && isSpaceByte(s[i]) {
		i++
	}
	return i
}

// skipFoldedWordChars returns the end of the run of (?i)\w runes at i.
func skipFoldedWordChars(s string, i int) int {
	for i < len(s) {
		switch {
		case isWordByte(s[i]):
			i++
		case strings.HasPrefix(s[i:], foldLongS):
			i += len(foldLongS)
		case strings.HasPrefix(s[i:], foldKelvin):
			i += len(foldKelvin)
		default:
			return i
		}
	}
	return i
}

// verifyAt reports the pattern match whose leading word ends at end, as the
// byte range [start, stop) of s. Once the word's start is fixed the match is
// unique: every repetition in the tail is followed by a byte it cannot
// consume, so backtracking never shortens one. Hence, for occurrences of the
// word taken left to right, the first that verifies is the leftmost match
// FindString returns.
func (v *wordVerifier) verifyAt(s string, end int) (start, stop int, ok bool) {
	start, ok = foldedWordStart(s, end, v.word)
	if !ok || !atWordBoundary(s, start) {
		return 0, 0, false
	}
	switch v.tail {
	case tailBoundary:
		if atWordBoundary(s, end) {
			return start, end, true
		}
	case tailParen:
		if i := skipSpace(s, end); i < len(s) && s[i] == '(' {
			return start, i + 1, true
		}
	case tailWord, tailNamedWord:
		i := skipSpace(s, end)
		if i == end {
			return 0, 0, false
		}
		if v.tail == tailNamedWord {
			name := skipFoldedWordChars(s, i)
			if name == i {
				return 0, 0, false
			}
			if i = skipSpace(s, name); i == name {
				return 0, 0, false
			}
		}
		if stop, ok := foldedWordEnd(s, i, v.word2); ok && atWordBoundary(s, stop) {
			return start, stop, true
		}
	}
	return 0, 0, false
}

const maxExact = 16

type literalInfo struct {
	exact []string // nil = unknown
	cnf   [][]string
}

// requiredLiterals derives an AND of any-of clauses that every regex match must
// contain. Exact alternatives are crossed through concatenations up to maxExact;
// unknown text breaks a run, while assertions preserve it. Non-ASCII literal runs
// are discarded conservatively. Invalid expressions have no filter.
func requiredLiterals(expr string) [][]string {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil
	}
	re = re.Simplify()
	in := deriveLiteralInfo(re)
	if in.exact != nil {
		in.cnf = appendLiteralClause(in.cnf, in.exact)
	}
	return normalizeLiteralCNF(in.cnf)
}

func crossLiterals(a, b []string) []string {
	var out []string
	for _, x := range a {
		for _, y := range b {
			out = appendUniqueLiteral(out, x+y)
		}
	}
	return out
}

func appendUniqueLiteral(s []string, v string) []string {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

func normalizeLiteralClause(set []string) []string {
	var out []string
	for i, s := range set {
		if s == "" {
			return nil
		}
		redundant := false
		for j, t := range set {
			if i != j && strings.Contains(s, t) && (len(t) < len(s) || j < i) {
				redundant = true
				break
			}
		}
		if !redundant {
			out = appendUniqueLiteral(out, s)
		}
	}
	return out
}

func appendLiteralClause(cnf [][]string, set []string) [][]string {
	c := normalizeLiteralClause(set)
	if len(c) == 0 {
		return cnf
	}
	return append(cnf, c)
}

// literalClauseImplies reports whether every member of d contains a member of c.
func literalClauseImplies(d, c []string) bool {
	for _, x := range d {
		ok := false
		for _, y := range c {
			if strings.Contains(x, y) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func normalizeLiteralCNF(cnf [][]string) [][]string {
	var out [][]string
	for i, c := range cnf {
		drop := false
		for j, d := range cnf {
			if i == j {
				continue
			}
			if literalClauseImplies(d, c) && (!literalClauseImplies(c, d) || j < i) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, c)
		}
	}
	return out
}

func bestLiteralClause(cnf [][]string) []string {
	var best []string
	for _, c := range cnf {
		if best == nil || len(c) < len(best) {
			best = c
		}
	}
	return best
}

func deriveLiteralInfo(re *syntax.Regexp) literalInfo {
	switch re.Op {
	case syntax.OpLiteral:
		var b []byte
		for _, r := range re.Rune {
			if r >= utf8.RuneSelf {
				return literalInfo{}
			}
			b = append(b, byte(unicode.ToLower(r)))
		}
		return literalInfo{exact: []string{string(b)}}
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return literalInfo{exact: []string{""}}
	case syntax.OpCapture:
		return deriveLiteralInfo(re.Sub[0])
	case syntax.OpConcat:
		cur := []string{""}
		var cnf [][]string
		allExact := true
		var flat []*syntax.Regexp
		var flatten func(subs []*syntax.Regexp)
		flatten = func(subs []*syntax.Regexp) {
			for _, sub := range subs {
				for sub.Op == syntax.OpCapture {
					sub = sub.Sub[0]
				}
				if sub.Op == syntax.OpConcat {
					flatten(sub.Sub)
					continue
				}
				flat = append(flat, sub)
			}
		}
		flatten(re.Sub)
		for _, sub := range flat {
			x := deriveLiteralInfo(sub)
			if x.exact != nil {
				if len(cur)*len(x.exact) <= maxExact {
					cur = crossLiterals(cur, x.exact)
				} else {
					allExact = false
					cnf = appendLiteralClause(cnf, cur)
					cur = x.exact
				}
				continue
			}
			allExact = false
			cnf = appendLiteralClause(cnf, cur)
			cnf = append(cnf, x.cnf...)
			cur = []string{""}
		}
		if allExact {
			return literalInfo{exact: cur}
		}
		return literalInfo{cnf: appendLiteralClause(cnf, cur)}
	case syntax.OpAlternate:
		var union []string
		exactOK := true
		var clause []string
		clauseOK := true
		for _, sub := range re.Sub {
			x := deriveLiteralInfo(sub)
			if x.exact != nil {
				for _, s := range x.exact {
					union = appendUniqueLiteral(union, s)
				}
				clause = append(clause, x.exact...)
				continue
			}
			exactOK = false
			b := bestLiteralClause(x.cnf)
			if b == nil {
				clauseOK = false
			}
			clause = append(clause, b...)
		}
		if exactOK && len(union) <= maxExact {
			return literalInfo{exact: union}
		}
		if !clauseOK {
			return literalInfo{}
		}
		return literalInfo{cnf: appendLiteralClause(nil, clause)}
	case syntax.OpQuest:
		x := deriveLiteralInfo(re.Sub[0])
		if x.exact != nil && len(x.exact)+1 <= maxExact {
			return literalInfo{exact: appendUniqueLiteral(append([]string(nil), x.exact...), "")}
		}
		return literalInfo{}
	case syntax.OpPlus:
		x := deriveLiteralInfo(re.Sub[0])
		if x.exact != nil {
			return literalInfo{cnf: appendLiteralClause(nil, x.exact)}
		}
		return literalInfo{cnf: x.cnf}
	case syntax.OpRepeat:
		if re.Min < 1 {
			return literalInfo{}
		}
		x := deriveLiteralInfo(re.Sub[0])
		if x.exact != nil {
			return literalInfo{cnf: appendLiteralClause(nil, x.exact)}
		}
		return literalInfo{cnf: x.cnf}
	}
	return literalInfo{}
}

// litSet records the presence of up to 128 interned ASCII literals.
type litSet [2]uint64

func (s *litSet) add(id int) { s[id/64] |= 1 << (id % 64) }

func (s litSet) hasAll(required litSet) bool {
	return s[0]&required[0] == required[0] && s[1]&required[1] == required[1]
}

func (s litSet) intersects(other litSet) bool {
	return s[0]&other[0] != 0 || s[1]&other[1] != 0
}

// litFilter combines singleton clauses into all and keeps disjunctions in anyOf.
type litFilter struct {
	all   litSet
	anyOf []litSet
}

func (f *litFilter) pass(present litSet) bool {
	if !present.hasAll(f.all) {
		return false
	}
	for _, clause := range f.anyOf {
		if !present.intersects(clause) {
			return false
		}
	}
	return true
}

// scanPrefilter is passed by value; its zero value disables filters and guards.
type scanPrefilter struct {
	on      bool
	present litSet
}
