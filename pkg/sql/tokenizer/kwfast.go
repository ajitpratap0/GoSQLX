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
	"encoding/binary"
	"sort"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// Word-at-a-time keyword lookup for readIdentifier.
//
// Every key of kwTable is ASCII and at most kwFastMaxLen (12) bytes long, so
// an identifier of up to 12 bytes fits in two little-endian uint64 words: lo
// holds bytes 0-7, the low half of hi holds bytes 8-11, and the top byte of
// hi holds the length (so a key is told apart from its prefixes even if the
// word were to contain a NUL byte). The word is loaded with two 8-byte reads,
// masked to its length, rejected for the Unicode path if any byte has bit 7
// set, upper-cased eight bytes at a time (swarUpper), hashed with two
// multiplications and compared with two word compares, instead of an FNV-1a
// loop over each byte followed by a string compare.
//
// kwWTable is built in init from kwTable and gives the same answers as
// asciiUpperHash+kwLookup for every word (TestKwFastParity).

// kwFastMaxLen is the longest key in kwTable; init checks it.
const kwFastMaxLen = 12

// kwFastLoad is the number of bytes kwFind reads from the start of a word.
const kwFastLoad = 16

const (
	lsb8 = 0x0101010101010101
	msb8 = 0x8080808080808080
)

// swarUpper upper-cases the ASCII letters among the eight bytes of x and
// leaves every other byte, including bytes with bit 7 set, unchanged. No lane
// carries into the next: each lane sum is at most 0x7f+0x1f.
func swarUpper(x uint64) uint64 {
	lo7 := x & (0x7f * lsb8)
	geA := lo7 + (0x80-'a')*lsb8     // bit 7 set where lo7 >= 'a'
	gtZ := lo7 + (0x80-('z'+1))*lsb8 // bit 7 set where lo7 > 'z'
	lower := (geA &^ gtZ) &^ x & msb8
	return x &^ (lower >> 2) // clear 0x20 in each lower-case letter
}

// kwEntryW is one slot of kwWTable. An unused slot has lo == 0; a key always
// has a non-zero first byte.
type kwEntryW struct {
	lo, hi        uint64
	typ           models.TokenType // valid only when isKeyword
	isKeyword     bool
	compoundStart bool
}

const kwWTableBits = 9

// kwWTable is an open-addressed (linear probing) table of the kwTable keys,
// keyed by their packed form. It is read-only after init.
var kwWTable [1 << kwWTableBits]kwEntryW

func kwWHash(lo, hi uint64) uint32 {
	h := (lo ^ hi*0xC2B2AE3D27D4EB4F) * 0x9E3779B97F4A7C15
	return uint32(h >> (64 - kwWTableBits))
}

// kwPack packs an upper-cased key of 1 to kwFastMaxLen bytes the way kwFind
// packs a word.
func kwPack(s string) (lo, hi uint64) {
	for i := 0; i < len(s); i++ {
		if i < 8 {
			lo |= uint64(s[i]) << (8 * i)
		} else {
			hi |= uint64(s[i]) << (8 * (i - 8))
		}
	}
	return lo, hi | uint64(len(s))<<56
}

// buildKwWTable fills kwWTable from kwTable. The init of keyword_lookup.go
// calls it once kwTable is complete. Keys are inserted in sorted order so the
// probe layout is the same in every process.
func buildKwWTable() {
	keys := make([]string, 0, kwTableSize/2)
	for i := range kwTable {
		if kwTable[i].used {
			keys = append(keys, kwTable[i].key)
		}
	}
	if len(keys) > len(kwWTable)/2 {
		panic("tokenizer: kwWTable load factor exceeds 0.5; increase kwWTableBits")
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(k) == 0 || len(k) > kwFastMaxLen {
			panic("tokenizer: keyword " + k + " does not fit kwFastMaxLen")
		}
		src := kwLookup(kwHash(k), []byte(k))
		lo, hi := kwPack(k)
		i := kwWHash(lo, hi)
		for kwWTable[i].lo != 0 {
			i = (i + 1) & (1<<kwWTableBits - 1)
		}
		kwWTable[i] = kwEntryW{lo: lo, hi: hi, typ: src.typ, isKeyword: src.isKeyword, compoundStart: src.compoundStart}
	}
}

// kwFind looks up the word in[start:start+n] (n >= 1) in the keyword table,
// ignoring ASCII case. It returns the entry, or nil when the word is not a
// key, and ascii == false (with a nil entry) when the word holds a byte >=
// 0x80, in which case the caller must use the Unicode path. A word longer
// than every key is never a key, so only its ASCII-ness is computed.
func kwFind(in []byte, start, n int) (e *kwEntryW, ascii bool) {
	if n > kwFastMaxLen {
		for _, c := range in[start : start+n] {
			if c >= utf8.RuneSelf {
				return nil, false
			}
		}
		return nil, true
	}
	var b []byte
	var tail [kwFastLoad]byte
	if start+kwFastLoad <= len(in) {
		b = in[start : start+kwFastLoad]
	} else {
		// Near the end of the input: copy the word so the loads stay in
		// bounds. The bytes after it are zero and masked off anyway.
		copy(tail[:], in[start:start+n])
		b = tail[:]
	}
	lo := binary.LittleEndian.Uint64(b)
	hi := binary.LittleEndian.Uint64(b[8:])
	// Keep the first n bytes: all of lo when n >= 8, and n-8 bytes of hi
	// (none when n <= 8; Go shifts of 64 or more give 0).
	lo &= ^uint64(0) >> (8 * uint(8-min(n, 8)))
	hi &= ^uint64(0) >> uint(128-8*n)
	if (lo|hi)&msb8 != 0 {
		return nil, false
	}
	lo, hi = swarUpper(lo), swarUpper(hi)|uint64(n)<<56
	for i := kwWHash(lo, hi); ; i = (i + 1) & (1<<kwWTableBits - 1) {
		e := &kwWTable[i]
		if e.lo == lo && e.hi == hi {
			return e, true
		}
		if e.lo == 0 {
			return nil, true
		}
	}
}
