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
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// wordSources lists every table wordTable is built from, with its flag.
func wordSources() []struct {
	name  string
	words map[string]bool
	flag  wordFlags
} {
	return []struct {
		name  string
		words map[string]bool
		flag  wordFlags
	}{
		{"sqlKeywords", sqlKeywords, inKeywords},
		{"termEnd", termEnd, inTermEnd},
		{"termStart", termStart, inTermStart},
		{"ambiguousWords", ambiguousWords, inAmbiguous},
		{"clickhouseFuncWords", clickhouseFuncWords, inClickhouseFunc},
		{"clickhouseStructural", clickhouseStructural, inClickhouseStructural},
		{"clickhouseTermStartPunct", clickhouseTermStartPunct, inClickhouseTermStartPunct},
	}
}

// TestKeywordTableInvariant pins what the L007 lookups rely on: every
// sqlKeywords key is at least two bytes long and starts with A-Z (the
// keywordEntry pre-filter), every table key is upper-case ASCII of at most
// maxKeywordLen bytes (the wordTable key width), and wordTable is at most half
// full and holds exactly the table words with their flags.
func TestKeywordTableInvariant(t *testing.T) {
	for w := range sqlKeywords {
		if len(w) < 2 || w[0] < 'A' || w[0] > 'Z' {
			t.Errorf("sqlKeywords key %q: want at least 2 bytes starting with A-Z", w)
		}
	}
	want := map[string]wordFlags{}
	for _, src := range wordSources() {
		for w, member := range src.words {
			if !member {
				t.Errorf("%s[%q] is false; the table builder skips it", src.name, w)
				continue
			}
			if len(w) == 0 || len(w) > maxKeywordLen || !isASCIIWord(w) || w != strings.ToUpper(w) {
				t.Errorf("%s key %q: want 1..%d upper-case ASCII bytes", src.name, w, maxKeywordLen)
			}
			want[w] |= src.flag
		}
	}
	got := map[string]wordFlags{}
	for i := range wordTable {
		if e := &wordTable[i]; e.n != 0 {
			if _, dup := got[e.name()]; dup {
				t.Errorf("wordTable holds %q twice", e.name())
			}
			got[e.name()] = e.flags
			if k, ok := foldASCIIKey(e.name()); !ok || k != e.key {
				t.Errorf("wordTable[%q] key does not match its name", e.name())
			}
		}
	}
	if len(got)*2 > len(wordTable) {
		t.Errorf("wordTable load %d/%d is above one half; raise wordTableBits", len(got), len(wordTable))
	}
	if len(got) != len(want) {
		t.Errorf("wordTable holds %d words, want %d", len(got), len(want))
	}
	for w, f := range want {
		if got[w] != f {
			t.Errorf("wordTable[%q] flags = %07b, want %07b", w, got[w], f)
		}
		if wordFlagsOf(w) != f || wordFlagsOf(strings.ToLower(w)) != f {
			t.Errorf("wordFlagsOf(%q) = %07b, want %07b", w, wordFlagsOf(w), f)
		}
	}
}

// oldKeywordUpper and oldUpperLookup are the lookups L007 used before
// wordTable (keywordUpper and upperLookup): maps keyed by the upper-cased
// string.
var oldSQLKeywordNames = func() map[string]string {
	m := make(map[string]string, len(sqlKeywords))
	for k := range sqlKeywords {
		m[k] = k
	}
	return m
}()

func oldKeywordUpper(word string) (string, bool) {
	var buf [maxKeywordLen]byte
	if len(word) > maxKeywordLen {
		return "", false
	}
	for i := 0; i < len(word); i++ {
		c := word[i]
		if c >= 0x80 {
			return "", false
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		buf[i] = c
	}
	up, ok := oldSQLKeywordNames[string(buf[:len(word)])]
	return up, ok
}

func oldUpperLookup(m map[string]bool, s string) bool {
	var buf [24]byte
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return m[strings.ToUpper(s)]
		}
	}
	if len(s) > len(buf) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		buf[i] = c
	}
	return m[string(buf[:len(s)])]
}

// checkLookupDifferential compares every new lookup of word with the old one.
func checkLookupDifferential(t *testing.T, word string) {
	t.Helper()
	oldUp, oldOK := oldKeywordUpper(word)
	if e, ok := keywordEntry(word); ok != oldOK || (ok && e.name() != oldUp) {
		t.Fatalf("keywordEntry(%q) = %v, %v; old keywordUpper %q, %v", word, e, ok, oldUp, oldOK)
	}
	if isSQLKeyword(word) != oldOK || IsKeywordWord(word) != oldOK {
		t.Fatalf("isSQLKeyword(%q) = %v, want %v", word, !oldOK, oldOK)
	}
	for _, src := range wordSources() {
		if got, want := wordIn(word, src.flag), oldUpperLookup(src.words, word); got != want {
			t.Fatalf("wordIn(%q, %s) = %v, old lookup %v", word, src.name, got, want)
		}
	}
}

// TestKeywordLookupCorpusDifferential compares the old and new lookups on
// every token value of every corpus file, tokenized in every dialect.
func TestKeywordLookupCorpusDifferential(t *testing.T) {
	seen := map[string]bool{}
	files := 0
	for _, root := range []string{"../../../../testdata/realworld", "../../../../testdata/corpus"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || filepath.Ext(path) != ".sql" {
				return nil
			}
			data, err := os.ReadFile(path) // #nosec G304 -- repository test fixture
			if err != nil {
				return err
			}
			files++
			for _, d := range sqlkeywords.AllDialects() {
				tkz := tokenizer.GetTokenizer()
				tkz.SetDialect(d)
				toks, terr := tkz.TokenizeString(string(data))
				if terr == nil {
					for _, tok := range toks {
						seen[tok.Token.Value] = true
						for part := range strings.FieldsSeq(tok.Token.Value) {
							seen[part] = true
						}
					}
				}
				tokenizer.PutTokenizer(tkz)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files == 0 || len(seen) < 1000 {
		t.Fatalf("corpus too small: %d files, %d distinct tokens", files, len(seen))
	}
	keywords := 0
	for word := range seen {
		checkLookupDifferential(t, word)
		if _, ok := oldKeywordUpper(word); ok {
			keywords++
		}
	}
	if keywords < len(sqlKeywords)/2 {
		t.Errorf("only %d distinct keyword spellings in the corpus", keywords)
	}
	t.Logf("%d files, %d distinct tokens, %d keyword spellings", files, len(seen), keywords)
}

// lookupSeeds are edge cases for the lookup differential: case variants,
// lengths around the key width, NUL padding, punctuation and non-ASCII words
// that Unicode upper-casing folds onto ASCII keywords (U+0131 to I, U+017F to
// S).
func lookupSeeds() []string {
	seeds := []string{
		"", "a", "A", "as", "AS", "aS", "As", "by", "BY", "is", "on", "or", "in",
		"select", "SELECT", "SeLeCt", "selectx", "materialized", "MATERIALIZED",
		"CONSTRAINT", "RECURSIVE", "UNBOUNDED", "PRECEDING", "1select", "_select",
		"@rows", "@@", "::", "||", "<=", ">=", "<>", "!=", ",", ")", ";", "]", "}",
		"(", "*", "%", "+", "-", "/", "=", "<", ">", "AS\x00", "\x00AS", "AND\x00\x00",
		"abcdefghijklmnop", "abcdefghijklmnopq", "materializedxxxx", "materializedxxxxx",
		strings.Repeat("a", 24), strings.Repeat("a", 25), "lıke", "LIKE\u0131",
		"ſelect", "ſet", "iſ", "ıs", "ın", "ſ", "ı", "naïve", "café", "Ａnd",
		"\xff", "a\xffb", "SELECT\xc5", "ǈ", "ﬀ", "ẞ", "k", "\u212aey",
	}
	return seeds
}

func TestKeywordLookupSeedDifferential(t *testing.T) {
	for _, s := range lookupSeeds() {
		checkLookupDifferential(t, s)
		checkLookupDifferential(t, strings.ToLower(s))
		checkLookupDifferential(t, strings.ToUpper(s))
	}
}

// TestKeywordLookupRandomDifferential compares the lookups on random words
// built from keyword pieces, ASCII and non-ASCII letters and punctuation.
func TestKeywordLookupRandomDifferential(t *testing.T) {
	alphabet := []string{"a", "S", "e", "L", "c", "T", "_", "1", "\x00", "ı", "ſ", "é", "K", ".", "=", "<", ">", ":", "|", "\xff"}
	var pieces []string
	for w := range sqlKeywords {
		pieces = append(pieces, w, strings.ToLower(w))
	}
	rng := &splitMix{state: 1}
	n := 200000
	if testing.Short() {
		n = 20000
	}
	for range n {
		var b strings.Builder
		for range rng.IntN(4) + 1 {
			if rng.IntN(3) == 0 {
				b.WriteString(pieces[rng.IntN(len(pieces))])
			} else {
				b.WriteString(alphabet[rng.IntN(len(alphabet))])
			}
		}
		checkLookupDifferential(t, b.String())
	}
}

func FuzzKeywordLookupDifferential(f *testing.F) {
	for _, s := range lookupSeeds() {
		f.Add(s)
	}
	for w := range sqlKeywords {
		f.Add(strings.ToLower(w))
	}
	f.Fuzz(func(t *testing.T, word string) {
		checkLookupDifferential(t, word)
	})
}

// splitMix is a tiny deterministic SplitMix64 generator. The differential test
// needs a fixed, reproducible sequence, not randomness of any quality.
type splitMix struct{ state uint64 }

// IntN returns a value in [0, n).
func (s *splitMix) IntN(n int) int {
	s.state += 0x9e3779b97f4a7c15
	z := s.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	z ^= z >> 31
	return int(z % uint64(n))
}
