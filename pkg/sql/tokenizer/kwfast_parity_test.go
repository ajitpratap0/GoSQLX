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
)

// legacyKwFind is the keyword classification readIdentifier used before
// kwFind: asciiUpperHash+kwLookup for words that fit keywordKeyBufLen and
// isASCII for longer ones.
func legacyKwFind(word string) (e *kwEntry, ascii bool) {
	if len(word) <= keywordKeyBufLen {
		var kbuf [keywordKeyBufLen]byte
		h, ok := asciiUpperHash(kbuf[:len(word)], word)
		if !ok {
			return nil, false
		}
		return kwLookup(h, kbuf[:len(word)]), true
	}
	return nil, isASCII(word)
}

// checkKwFind compares kwFind with legacyKwFind for word placed with the
// given number of bytes before it and after it, so both the in-place 16-byte
// loads and the end-of-input copy are exercised.
func checkKwFind(t *testing.T, word string, before, after int) {
	t.Helper()
	in := make([]byte, 0, before+len(word)+after)
	in = append(in, strings.Repeat("(", before)...)
	in = append(in, word...)
	in = append(in, strings.Repeat("x", after)...)
	got, gotASCII := kwFind(in, before, len(word))
	want, wantASCII := legacyKwFind(word)
	if gotASCII != wantASCII {
		t.Fatalf("%q (+%d/%d): ascii = %v, want %v", word, before, after, gotASCII, wantASCII)
	}
	if (got == nil) != (want == nil) {
		t.Fatalf("%q (+%d/%d): found = %v, want %v", word, before, after, got != nil, want != nil)
	}
	if got != nil && (got.typ != want.typ || got.isKeyword != want.isKeyword || got.compoundStart != want.compoundStart) {
		t.Fatalf("%q: entry {%v %v %v}, want {%v %v %v}", word,
			got.typ, got.isKeyword, got.compoundStart, want.typ, want.isKeyword, want.compoundStart)
	}
}

func checkKwFindAll(t *testing.T, word string) {
	t.Helper()
	for _, after := range []int{0, 1, 3, kwFastLoad} {
		checkKwFind(t, word, 0, after)
	}
	checkKwFind(t, word, 5, 0)
	checkKwFind(t, word, 5, kwFastLoad)
}

// TestKwFastParity checks that kwFind classifies words exactly like
// asciiUpperHash+kwLookup: every key in every upper/lower case combination,
// near misses (one byte replaced, appended or dropped, including '$', '#',
// NUL and non-ASCII bytes), about 1.9M random words, and words at the end of
// the input.
func TestKwFastParity(t *testing.T) {
	var keys []string
	for i := range kwTable {
		if kwTable[i].used {
			keys = append(keys, kwTable[i].key)
		}
	}
	if len(keys) == 0 {
		t.Fatal("kwTable is empty")
	}
	repl := []byte("abcXYZ_09$#@[`{\x00\x7f\x80\xc3\xff ")
	for _, k := range keys {
		// Every case combination of the letters (at most 2^12).
		var letters []int
		for i := 0; i < len(k); i++ {
			if k[i] >= 'A' && k[i] <= 'Z' {
				letters = append(letters, i)
			}
		}
		for m := 0; m < 1<<len(letters); m++ {
			b := []byte(k)
			for j, pos := range letters {
				if m&(1<<j) != 0 {
					b[pos] += 'a' - 'A'
				}
			}
			checkKwFind(t, string(b), 0, kwFastLoad)
		}
		checkKwFindAll(t, k)
		checkKwFindAll(t, strings.ToLower(k))
		// Near misses.
		for x := 0; x < len(k); x++ {
			for _, c := range repl {
				b := []byte(k)
				b[x] = c
				checkKwFindAll(t, string(b))
			}
		}
		for _, c := range repl {
			checkKwFindAll(t, k+string(c))
			checkKwFindAll(t, string(c)+k)
		}
		checkKwFindAll(t, k+"S")
		checkKwFindAll(t, k+k)
		if len(k) > 1 {
			checkKwFindAll(t, k[:len(k)-1])
			checkKwFindAll(t, k[1:])
		}
	}

	r := rand.New(rand.NewSource(7))
	alpha := []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789$#@[`{\xc3\xa9\x80\xff/:")
	upper := []byte("ABCDEFGHIJKLMNOPRSTUVWY_")
	n := 1_900_000
	if testing.Short() {
		n = 200_000
	}
	for i := range n {
		var b []byte
		if i%4 == 0 {
			// Mostly key letters, so that more random words hit or
			// nearly hit a key.
			b = make([]byte, 1+r.Intn(kwFastMaxLen))
			for j := range b {
				b[j] = upper[r.Intn(len(upper))] | byte(r.Intn(2))*0x20&^0x40
			}
		} else {
			b = make([]byte, 1+r.Intn(kwFastMaxLen+4))
			for j := range b {
				b[j] = alpha[r.Intn(len(alpha))]
			}
		}
		checkKwFind(t, string(b), 0, r.Intn(kwFastLoad+1))
	}
	// Long words: beyond kwFastMaxLen and beyond keywordKeyBufLen.
	for _, w := range []string{
		strings.Repeat("a", kwFastMaxLen+1), strings.Repeat("A", 40),
		"current_timestamp_x", "abcdefghijklmnopqrstuvwxyz0123456789é",
	} {
		checkKwFindAll(t, w)
	}
}

// TestSwarUpper checks swarUpper against byte-wise ASCII upper-casing for
// every byte value in every lane.
func TestSwarUpper(t *testing.T) {
	for c := 0; c < 256; c++ {
		want := byte(c)
		if want >= 'a' && want <= 'z' {
			want -= 'a' - 'A'
		}
		for lane := 0; lane < 8; lane++ {
			// Surround the lane with bytes that would expose a carry.
			x := uint64(0x617a7fff617a7fff) // 'a', 'z', 0x7f, 0xff
			x &^= 0xff << (8 * lane)
			x |= uint64(c) << (8 * lane)
			got := byte(swarUpper(x) >> (8 * lane))
			if got != want {
				t.Fatalf("swarUpper byte %#x in lane %d = %#x, want %#x", c, lane, got, want)
			}
			// The other lanes are untouched by this one.
			for o := 0; o < 8; o++ {
				if o == lane {
					continue
				}
				ob := byte(x >> (8 * o))
				ow := ob
				if ow >= 'a' && ow <= 'z' {
					ow -= 'a' - 'A'
				}
				if g := byte(swarUpper(x) >> (8 * o)); g != ow {
					t.Fatalf("byte %#x in lane %d changed lane %d: %#x, want %#x", c, lane, o, g, ow)
				}
			}
		}
	}
}
