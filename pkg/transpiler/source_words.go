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

import "strings"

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
	wordSubstr // also the functions of text_units.go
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
	wordClickHouse // read for that source only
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
	wordLock // LIMIT too, which SQL Server lacks
	wordNamedSyntax
	// The functions, not the joins.
	wordLeftCall
	wordLeftSpaceCall
	wordRightCall
	wordRightSpaceCall
)

// sourceWords are the lower-case words in the order of the constants. A bar
// separates words that share a constant: a stage that acts on one of them also
// runs for the others, which only costs time.
var sourceWords = [...]string{"grouping", "order", "null", "union", "except", "intersect", "minus", "all",
	"greatest", "least", "regexp|xor", "update", "delete", "left", "substr|length|lpad|rpad|reverse|position", "trim", "if", "filter", "distinct",
	"decode|nvl2|div0|database|schema|newid|charindex|convert|try_cast|db_name|utc_|sys_extract_utc|from_tz|new_time|tz_offset|sessiontimezone|dbtimezone|median|last_day|year(|year (|month(|month (|day(|day (|hour(|hour (|minute(|minute (|second(|second (|quarter|dayof|week|yearofweek", "equal", "window", "materialized",
	"bool", "every", "role", "tval|next|previous", "currval", "duplicate", "offset", "join", "public", "big",
	"stddev", "variance", "log", "concat", "trunc", "md5", "sha", "instr", "string_agg", "group_concat", "groupconcat|median|last_day|any|tod|tos|toy|tom|toh|add|subtract|yesterday|final|sample|fill|global|setting", "listagg", "date", "time", "interval|extract|months", "to_char", "now", "qualify|ties|percent|prewhere|rownum|numbers|generat|seq4|seq8", "locate", "signed", "mid(",
	"apply|lateral", "index|key", "priority|quick|delayed|straight|ignore|hash|merge|loop|remote|nowait|noexpand", "with|option|lock|read|snapshot|serializable|force|limit",
	"ilike|glob|match|sounds|struct|value|model|json|xml",
	"left(", "left (", "right(", "right ("}

// maxSourceWords bounds the words above, counting each one between bars.
const maxSourceWords = 160

// wordTable holds the words grouped by their first two letters. first is the
// position after the group's first word in words, and 0 without a word.
type wordTable struct {
	first [1 << 10]uint8
	words [maxSourceWords]struct {
		text  string
		set   wordSet
		third byte // the third byte with bit 0x20 set, 0 without one
		more  bool // the next word is in the same group
	}
}

// letterPair is the same for both letter cases. Other bytes can collide with
// letters, so a match is compared in full.
func letterPair(a, b byte) uint16 { return uint16(a&31)<<5 | uint16(b&31) }

var wordStarts = func() (t wordTable) {
	n := 0
	for pair := range uint16(len(t.first)) {
		start := n
		for k, words := range sourceWords {
			for w := range strings.SplitSeq(words, "|") {
				if letterPair(w[0], w[1]) == pair {
					t.words[n].text, t.words[n].set, t.words[n].more = w, 1<<k, true
					if len(w) > 2 {
						t.words[n].third = w[2] | 0x20
					}
					n++
				}
			}
		}
		if n > start {
			t.first[pair] = uint8(start + 1)
			t.words[n-1].more = false
		}
	}
	return t
}()

// findWords returns the words that occur in sql in any letter case, also
// inside a longer word, a string or a comment: a superset test.
func findWords(sql string) wordSet {
	var found wordSet
	for i := 1; i < len(sql); i++ {
		k := wordStarts.first[letterPair(sql[i-1], sql[i])]
		if k == 0 {
			continue
		}
		var third byte
		if i+1 < len(sql) {
			third = sql[i+1] | 0x20
		}
		for ; ; k++ {
			w := &wordStarts.words[k-1]
			if (w.third == third || w.third == 0) && found&w.set == 0 && hasPrefixFold(sql[i-1:], w.text) {
				found |= w.set
			}
			if !w.more {
				break
			}
		}
	}
	return found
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
