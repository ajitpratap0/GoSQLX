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

package keywords

import (
	"math/bits"
	"strings"
	"sync"
	"testing"
	"unicode"
	"unicode/utf8"
)

// This file keeps the byte-at-a-time automaton that DetectDialect used before
// the byte class/flag tables and the premultiplied state stride, verbatim apart
// from the legacy prefix on its identifiers. TestDetectScoresEquivalence pins
// the table-driven implementation to it, score vector for score vector.

// The automaton is built lazily from the hint table. Each output bit identifies
// one weighted hint, including duplicate patterns with different dialects.
const legacyMatcherClasses = 30

// legacyNonASCIIFold is the byte a folded non-ASCII rune is mapped to. It must stay
// >= utf8.RuneSelf, so it is a word separator that classifies as legacyClassOther.
const legacyNonASCIIFold = 128

const (
	legacyClassOther      = 0
	legacyClassDigit      = 27
	legacyClassUnderscore = 28
	legacyClassSpace      = 29
)

type legacyMatcherHint struct {
	length  int
	dialect int
	weight  int
}

var legacyDetectorOnce sync.Once
var legacyDetectorClasses [256]uint8
var legacyDetectorTransitions []uint16
var legacyDetectorOutputs []uint64
var legacyDetectorHints []legacyMatcherHint

func legacyBuildDetector() {
	for c := byte('A'); c <= 'Z'; c++ {
		legacyDetectorClasses[c] = c - 'A' + 1
	}
	for c := byte('0'); c <= '9'; c++ {
		legacyDetectorClasses[c] = legacyClassDigit
	}
	legacyDetectorClasses['_'] = legacyClassUnderscore
	legacyDetectorClasses[' '] = legacyClassSpace

	// An upper bound on trie nodes allows building without growing the scratch table.
	maxNodes := 1 + 2*len("NVL")
	for _, h := range dialectHints {
		maxNodes += len(h.pattern)
	}
	if maxNodes > 1<<16 {
		panic("dialect detector exceeds uint16 node capacity")
	}
	transitions := make([]uint16, maxNodes*legacyMatcherClasses)
	outputs := make([]uint64, maxNodes)
	fail := make([]uint16, maxNodes)
	legacyDetectorHints = make([]legacyMatcherHint, 0, len(dialectHints)+2)
	nodes := 1
	add := func(pattern string, dialect, weight int) {
		id := len(legacyDetectorHints)
		if id >= 64 {
			panic("dialect detector hints exceed 64-bit bitset capacity")
		}
		legacyDetectorHints = append(legacyDetectorHints, legacyMatcherHint{len(pattern), dialect, weight})
		node := 0
		for i := 0; i < len(pattern); i++ {
			class := legacyDetectorClasses[pattern[i]]
			if class == legacyClassOther || class == legacyClassDigit {
				panic("unsupported dialect hint byte")
			}
			index := node*legacyMatcherClasses + int(class)
			next := transitions[index]
			if next == 0 {
				next = uint16(nodes)
				nodes++
				transitions[index] = next
			}
			node = int(next)
		}
		outputs[node] |= uint64(1) << id
	}
	for _, h := range dialectHints {
		for i, d := range dialectPriority {
			if h.dialect == d {
				add(h.pattern, i, h.weight)
				break
			}
		}
	}
	add("NVL", dialectOracleIndex, 1)
	add("NVL", dialectSnowflakeIndex, 1)
	queue := make([]uint16, 0, nodes)
	for c := range legacyMatcherClasses {
		if n := transitions[c]; n != 0 {
			queue = append(queue, n)
		}
	}
	for head := 0; head < len(queue); head++ {
		n := int(queue[head])
		f := int(fail[n])
		outputs[n] |= outputs[f]
		for c := range legacyMatcherClasses {
			index := n*legacyMatcherClasses + c
			child := transitions[index]
			if child != 0 {
				fail[child] = transitions[f*legacyMatcherClasses+c]
				queue = append(queue, child)
			} else {
				transitions[index] = transitions[f*legacyMatcherClasses+c]
			}
		}
	}
	legacyDetectorTransitions = make([]uint16, nodes*legacyMatcherClasses)
	copy(legacyDetectorTransitions, transitions)
	legacyDetectorOutputs = make([]uint64, nodes)
	copy(legacyDetectorOutputs, outputs)
}

// legacyDialectScores streams uppercase characters through the matcher. Non-ASCII
// uppercase runes cannot occur in an ASCII hint and all their UTF-8 bytes are
// non-word bytes, so one sentinel preserves both matching and byte boundaries.
func legacyDialectScores(sql string) (scores [dialectCount]int) {
	legacyDetectorOnce.Do(legacyBuildDetector)
	var seen, pending, history uint64
	node := 0
	backtick, left, right, colon, previousColon := false, false, false, false, false
	// A match remains pending until the following byte establishes its end boundary.
	for i := 0; i <= len(sql); {
		var c byte
		if i < len(sql) {
			c = sql[i]
			i++
			if c >= utf8.RuneSelf {
				r, n := utf8.DecodeRuneInString(sql[i-1:])
				i += n - 1
				r = unicode.ToUpper(r)
				if r < utf8.RuneSelf {
					c = byte(r)
				} else {
					c = legacyNonASCIIFold
				}
			} else if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			switch c {
			case '`':
				backtick = true
			case '[':
				left = true
			case ']':
				right = true
			}
			if c == ':' && previousColon {
				colon = true
			}
			previousColon = c == ':'
		} else {
			i++ // Feed a non-word sentinel to flush the final pending match.
		}
		word := legacyIsWordChar(c)
		if !word {
			for pending != 0 {
				id := bits.TrailingZeros64(pending)
				bit := uint64(1) << id
				if seen&bit == 0 {
					h := legacyDetectorHints[id]
					scores[h.dialect] += h.weight
					seen |= bit
				}
				pending &^= bit
			}
		} else {
			pending = 0
		}
		node = int(legacyDetectorTransitions[node*legacyMatcherClasses+int(legacyDetectorClasses[c])])
		out := legacyDetectorOutputs[node] &^ seen
		for out != 0 {
			id := bits.TrailingZeros64(out)
			bit := uint64(1) << id
			if history&(uint64(1)<<(legacyDetectorHints[id].length-1)) == 0 {
				pending |= bit
			}
			out &^= bit
		}
		history <<= 1
		if word {
			history |= 1
		}
	}
	if backtick {
		scores[dialectMySQLIndex] += 3
	}
	if left && right {
		scores[dialectSQLServerIndex] += 3
	}
	if colon {
		scores[dialectPostgreSQLIndex] += 3
	}
	return
}

// legacyIsWordChar is the pre-table word-byte predicate.
func legacyIsWordChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

// equivalenceWords are the building blocks of the random inputs: every hint,
// case variants, quoting characters, colon pairs, Unicode characters that fold
// to ASCII under unicode.ToUpper (U+017F, U+0131), other non-ASCII text, an
// invalid UTF-8 byte, whitespace and word-boundary characters.
func equivalenceWords() []string {
	words := make([]string, 0, len(dialectHints)+40)
	for _, h := range dialectHints {
		words = append(words, h.pattern)
	}
	return append(words,
		"select", "from", "x", "`", "[", "]", "::", ":", ":::", "é", "ſ", "ı", "İ", "K", "ß",
		"日本", "\xff", "NVL", "nvl", "Nvl", "  ", "\n", "\t", "_", "1", "a$", "TOP", "top", "Top",
		"(", ")", "ſysdate", "ılike", "ILIKE_", "ILIKE0", "-- ", "'",
	)
}

// splitMix is a tiny deterministic splitmix64 generator. The equivalence tests
// need reproducible pseudo-random input, not randomness, so a fixed-seed
// generator keeps failures replayable.
type splitMix struct{ state uint64 }

func (s *splitMix) IntN(n int) int {
	s.state += 0x9e3779b97f4a7c15
	z := s.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	z ^= z >> 31
	return int(z % uint64(n)) // #nosec G115 -- n is a small positive constant
}

func TestDetectScoresEquivalence(t *testing.T) {
	const iterations = 300_000
	words := equivalenceWords()
	separators := " ,.;()[]"
	r := &splitMix{state: 0x6465746563743232}
	var sb strings.Builder
	for i := 0; i < iterations; i++ {
		sb.Reset()
		n := 1 + r.IntN(12)
		for j := 0; j < n; j++ {
			w := words[r.IntN(len(words))]
			switch r.IntN(4) {
			case 0:
				w = strings.ToLower(w)
			case 1:
				w = strings.ToUpper(w)
			}
			sb.WriteString(w)
			if r.IntN(2) == 0 {
				sb.WriteByte(separators[r.IntN(len(separators))])
			}
		}
		s := sb.String()
		if got, want := dialectScores(s), legacyDialectScores(s); got != want {
			t.Fatalf("scores differ for %q: got %v, want %v", s, got, want)
		}
	}
}

// TestDetectScoresEquivalenceBytes covers every single byte and every ordered
// byte pair around hint words, which random word mixes may not hit.
func TestDetectScoresEquivalenceBytes(t *testing.T) {
	for b := 0; b < 256; b++ {
		for _, s := range []string{
			string([]byte{byte(b)}),
			"ILIKE" + string([]byte{byte(b)}),
			string([]byte{byte(b)}) + "ILIKE",
			"TOP" + string([]byte{byte(b)}) + "TOP",
			string([]byte{byte(b), byte(b)}),
			"::" + string([]byte{byte(b)}) + ":",
		} {
			if got, want := dialectScores(s), legacyDialectScores(s); got != want {
				t.Fatalf("scores differ for %q: got %v, want %v", s, got, want)
			}
		}
	}
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			s := string([]byte{byte(a), byte(b)})
			if got, want := dialectScores(s), legacyDialectScores(s); got != want {
				t.Fatalf("scores differ for %q: got %v, want %v", s, got, want)
			}
		}
	}
}
