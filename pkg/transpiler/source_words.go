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

package transpiler

import (
	"math/bits"
	"strings"
)

// wordSet is a set of the words below. Most stages of transpile act only on
// constructs spelled with one of them, so the source text is searched once for
// all of them and the stages it cannot need are skipped.
type wordSet uint64

const (
	wordGrouping wordSet = 1 << iota
	wordOrder
	wordNull
	wordUnion
	wordExcept
	wordIntersect
	wordMinus
	wordAll
	wordGreatest
	wordLeast
	wordRegexp
	wordUpdate
	wordDelete
	wordLeft
	wordSubstr
	wordTrim
	wordIf
	wordFilter
	wordDistinct
	wordDecode
	wordEqual
	wordWindow
	wordMaterialized
	wordBool
	wordEvery
	wordRole
	wordNextSet // nextval, setval
	wordCurrval
	wordDuplicate
	wordOffset
	wordJoin
	wordPublic
	wordBig
	wordStddev
	wordVariance
	wordLog
	wordConcat
	wordTrunc
	wordMD5
	wordSHA
	wordInstr
	wordStringAgg
	wordGroupConcat
	wordGroupConcatCH
	wordListagg
	wordDate
	wordTime
	wordInterval
	wordToChar
	wordNow
	wordQualify
	wordLocate
	wordSigned
	wordMid // MySQL takes no space before the parenthesis
	wordLateral
	wordIndex
	wordPlan
	wordLock
	wordNamedSyntax
	// The functions, not the joins.
	wordLeftCall
	wordLeftSpaceCall
	wordRightCall
	wordRightSpaceCall
)

// sourceWords are the lower-case words in the order of the constants. A bar
// separates words that share a constant, as no stage tells them apart.
var sourceWords = [...]string{"grouping", "order", "null", "union", "except", "intersect", "minus", "all",
	"greatest", "least", "regexp", "update", "delete", "left", "substr", "trim", "if", "filter", "distinct",
	"decode", "equal", "window", "materialized",
	"bool", "every", "role", "tval", "currval", "duplicate", "offset", "join", "public", "big",
	"stddev", "variance", "log", "concat", "trunc", "md5", "sha", "instr", "string_agg", "group_concat", "groupconcat", "listagg", "date", "time", "interval", "to_char", "now", "qualify", "locate", "signed", "mid(",
	"apply|lateral", "index|key", "priority|quick|delayed|straight|ignore", "with|option|lock|read|snapshot|serializable|force",
	"xor|ilike|glob|match|sounds|struct|value|model|json|xml",
	"left(", "left (", "right(", "right ("}

// wordStarts[0] and wordStarts[1] hold the words with a given first and
// second byte, in either letter case.
var wordStarts = func() (t [2][256]wordSet) {
	for k, words := range sourceWords {
		for w := range strings.SplitSeq(words, "|") {
			for i := range t {
				t[i][w[i]] |= 1 << k
				t[i][w[i]&^0x20] |= 1 << k
			}
		}
	}
	return t
}()

// findWords returns the words that occur in sql in any letter case, also
// inside a longer word, a string or a comment: a superset test.
func findWords(sql string) wordSet {
	var found wordSet
	for i := 0; i+1 < len(sql); i++ {
		m := wordStarts[0][sql[i]] & wordStarts[1][sql[i+1]] &^ found
		for ; m != 0; m &= m - 1 {
			if hasAnyPrefixFold(sql[i:], sourceWords[bits.TrailingZeros64(uint64(m))]) {
				found |= m & -m
			}
		}
	}
	return found
}

// hasAnyPrefixFold reports whether s starts with one of the lower-case words,
// which a bar separates, ignoring case.
func hasAnyPrefixFold(s, words string) bool {
	for {
		w, rest, more := strings.Cut(words, "|")
		if hasPrefixFold(s, w) {
			return true
		}
		if !more {
			return false
		}
		words = rest
	}
}

// hasPrefixFold reports whether s starts with the lower-case ASCII word w,
// ignoring case.
func hasPrefixFold(s, w string) bool {
	if len(s) < len(w) {
		return false
	}
	for i := 0; i < len(w); i++ {
		if s[i]|0x20 != w[i]|0x20 {
			return false
		}
	}
	return true
}

// has reports whether s holds any word of w.
func (s wordSet) has(w wordSet) bool { return s&w != 0 }
