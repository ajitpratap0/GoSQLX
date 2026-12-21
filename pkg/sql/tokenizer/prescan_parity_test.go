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
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// legacyTokenBoundary and legacyPrescan are prescan as it was before the
// pair-table rewrite, kept as the reference for TestPrescanParity, with
// prescan's later change: any word byte after '"' or '`' starts a word (a
// delimited name is a Word too, whatever its first character).
var legacyTokenBoundary = func() (tbl [256]bool) {
	for _, c := range []byte(" \t\n\r,()[];.=<>+-*/%|&!^~:?") {
		tbl[c] = true
	}
	return tbl
}()

func (t *Tokenizer) legacyPrescan() int {
	est := 1 // EOF token
	words := 0
	inWord := false
	for i := 0; i < len(t.input); i++ {
		b := t.input[i]
		if !legacyTokenBoundary[b] {
			afterQuote := i > 0 && (t.input[i-1] == '"' || t.input[i-1] == '`')
			identStart := b >= utf8.RuneSelf || b == '_' || (b|0x20 >= 'a' && b|0x20 <= 'z')
			if (!inWord && identStart) || (afterQuote && b != '"' && b != '`') {
				words++
			}
			inWord = true
			continue
		}
		if inWord {
			est++
			inWord = false
		}
		switch b {
		case '\n':
			t.lineStarts = append(t.lineStarts, i+1)
		case ' ', '\t', '\r':
		default:
			est++
		}
	}
	if inWord {
		est++
	}
	t.wordHint = words
	if est < minTokenCapacity {
		est = minTokenCapacity
	}
	if est > MaxTokens+1 {
		est = MaxTokens + 1
	}
	return est
}

func checkPrescan(t *testing.T, name string, in []byte) {
	t.Helper()
	a := &Tokenizer{input: in, lineStarts: []int{0}}
	b := &Tokenizer{input: in, lineStarts: []int{0}}
	wantEst, gotEst := a.legacyPrescan(), b.prescan()
	if gotEst != wantEst || b.wordHint != a.wordHint || !slices.Equal(b.lineStarts, a.lineStarts) {
		shown := string(in)
		if len(shown) > 200 {
			shown = shown[:200] + "..."
		}
		t.Fatalf("%s %q: est %d, want %d; wordHint %d, want %d; %d lineStarts, want %d",
			name, shown, gotEst, wantEst, b.wordHint, a.wordHint, len(b.lineStarts), len(a.lineStarts))
	}
}

// TestPrescanParity checks that prescan returns the same estimate, wordHint
// and lineStarts as the byte-at-a-time version on every .sql file under
// testdata, on 20,000 random inputs with UTF-8, invalid and control bytes,
// and on inputs spanning several accumulator blocks.
func TestPrescanParity(t *testing.T) {
	files := 0
	err := filepath.WalkDir("../../../testdata", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".sql") {
			return err
		}
		in, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		checkPrescan(t, path, in)
		return nil
	})
	if err != nil {
		t.Fatalf("walk testdata: %v", err)
	}
	if files == 0 {
		t.Fatal("no .sql files found under testdata")
	}

	r := newTestRand(1)
	alpha := []byte("abcXYZ_09 \t\r\n\v\f\x00\x1b,()[];.=<>+-*/%|&!^~:?'\"`$#@\\{}\xc3\xa9\xe2\x82\xac\x80\xbf\xff")
	for i := range 20000 {
		n := r.Intn(120)
		if i%100 == 0 {
			n = r.Intn(4096)
		}
		b := make([]byte, n)
		for j := range b {
			b[j] = alpha[r.Intn(len(alpha))]
		}
		checkPrescan(t, "random", b)
	}

	// Multi-block inputs, including the densest estimate (alternating word
	// and punctuation bytes) and blocks that start or end inside a word.
	for _, unit := range []string{"a,", ",", "\n", "ab ", "x", "select a.b, c from t where d = 1\n"} {
		for _, n := range []int{prescanBlock - 1, prescanBlock, prescanBlock + 1, 3*prescanBlock + 7} {
			in := []byte(strings.Repeat(unit, n/len(unit)+1)[:n])
			checkPrescan(t, "block "+unit, in)
		}
	}
	checkPrescan(t, "empty", nil)
}

// BenchmarkPrescan compares prescan with the byte-at-a-time reference.
func BenchmarkPrescan(b *testing.B) {
	in := []byte(strings.Repeat(`SELECT u.id, u.name, COUNT(o.id) AS n FROM users u
LEFT JOIN orders o ON u.id = o.user_id WHERE u.created_at >= '2024-01-01'
GROUP BY u.id, u.name HAVING COUNT(o.id) > 0 ORDER BY n DESC LIMIT 100
`, 4))
	tkz := &Tokenizer{input: in, lineStarts: make([]int, 0, 64)}
	b.Run("legacy", func(b *testing.B) {
		b.SetBytes(int64(len(in)))
		for b.Loop() {
			tkz.lineStarts = append(tkz.lineStarts[:0], 0)
			tkz.legacyPrescan()
		}
	})
	b.Run("pair", func(b *testing.B) {
		b.SetBytes(int64(len(in)))
		for b.Loop() {
			tkz.lineStarts = append(tkz.lineStarts[:0], 0)
			tkz.prescan()
		}
	})
}
