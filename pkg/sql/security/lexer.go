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
	"math"
	"strings"
	"sync"
	"unicode"
)

// tokKind classifies a lexical token produced by lexSQL.
type tokKind uint8

const (
	tkWord   tokKind = iota + 1 // identifier or keyword, also @var and #temp
	tkNum                       // numeric literal
	tkStr                       // 'text', N'text', E'text', $tag$..$tag$
	tkQIdent                    // "name", `name`, [name]
	tkOp                        // operator
	tkPunct                     // ( ) , ; . { } [ ]
	tkParam                     // ? $1 :name
)

// token is a lexical token; start and end are byte offsets into the lexed
// text, which has the same length as the caller's original SQL. They are int32
// because a long script holds hundreds of thousands of tokens.
type token struct {
	kind       tokKind
	kw         kwID
	open       bool // string or quoted identifier without a closing quote
	start, end int32
}

// Offsets must fit a token: ScanSQL lexes nothing above MaxScanInputSize, and
// this stops compiling if that limit is ever raised to 2 GiB or more.
const _ = int32(MaxScanInputSize)

// offset converts a byte offset into the lexed text. It saturates, so a larger
// offset can never wrap to a negative one.
func offset(i int) int32 {
	return int32(min(i, math.MaxInt32)) // #nosec G115 -- capped, and offsets are never negative
}

// newToken returns the token of kind k that spans s[start:end].
func newToken(k tokKind, start, end int) token {
	return token{kind: k, start: offset(start), end: offset(end)}
}

// comment is a comment that lexSQL skipped.
type comment struct {
	start, end int
	block      bool
	closed     bool
	// before is the number of tokens that precede the comment.
	before int
}

// lexOpts selects one lexical interpretation. ScanSQL has no dialect, so it
// analyzes several of them and reports what any of them exposes.
type lexOpts struct {
	// backslash makes a backslash escape the next byte in '...' and "...".
	backslash bool
	// startQuote begins the text inside a quoted string, as input spliced into
	// an application's literal does ("x' OR 1=1 --" closes that literal).
	startQuote byte
	// hash treats # as a comment to the end of the line (MySQL).
	hash bool
	// mysqlDash makes "--" a comment only when whitespace or the end follows
	// (MySQL), so "1--1" is arithmetic there.
	mysqlDash bool
}

// lexed is the result of lexing one text under one lexOpts.
type lexed struct {
	toks     []token
	comments []comment
	// unterminated is the quote byte of a final string left open, or 0.
	unterminated byte
	// kwSeen has bit kwID set for each keyword that occurs outside strings.
	kwSeen uint64
	// ranges and stack are scratch space for statement splitting, pooled with
	// the token buffers.
	ranges []stmtRange
	stack  []byte
	// assign and assignStack are scratch space for textScan.setContext, and
	// pathA and pathB for textScan.samePath.
	assign       []bool
	assignStack  []bool
	pathA, pathB []byte
	// termCtx is scratch space for textScan.findTautologies.
	termCtx termContext
}

var lexedPool = sync.Pool{New: func() any {
	return &lexed{toks: make([]token, 0, 64), comments: make([]comment, 0, 4)}
}}

func getLexed() *lexed {
	l, ok := lexedPool.Get().(*lexed)
	if !ok {
		l = &lexed{}
	}
	l.toks = l.toks[:0]
	l.comments = l.comments[:0]
	l.unterminated = 0
	l.kwSeen = 0
	l.ranges = l.ranges[:0]
	l.stack = l.stack[:0]
	return l
}

// maxPooledTokens is the largest token buffer putLexed returns to the pool
// (6 MB); the pool is emptied by the GC.
const maxPooledTokens = 1 << 18

func putLexed(l *lexed) {
	if cap(l.toks) > maxPooledTokens {
		return
	}
	lexedPool.Put(l)
}

// reserveTokens makes room in out for the tokens of a text of n bytes before
// lexing it. A buffer fresh from the pool holds 64 tokens, and growing it by
// append to the size a long script needs copies it about five times over. SQL
// averages a little over 4 bytes per token (4.4 on the benchmark corpus), so
// n/4 tokens, capped at the largest pooled buffer, usually suffices in one
// allocation; append still grows the buffer past that when needed.
func reserveTokens(out *lexed, n int) {
	want := min(n/4, maxPooledTokens)
	if want <= cap(out.toks) {
		return
	}
	toks := make([]token, len(out.toks), want)
	copy(toks, out.toks)
	out.toks = toks
}

func wordStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c >= 0x80
}

func wordPart(c byte) bool {
	return wordStart(c) || c >= '0' && c <= '9' || c == '$' || c == '#'
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

// scanQuoted returns the index just past the closing quote of a quoted run
// that begins at s[i:] (after the opening quote). closed is false when the run
// reaches the end of s.
func scanQuoted(s string, i int, q byte, backslash bool) (end int, closed bool) {
	for i < len(s) {
		c := s[i]
		switch {
		case backslash && c == '\\' && (q == '\'' || q == '"'):
			i += 2
		case c == q:
			if i+1 < len(s) && s[i+1] == q {
				i += 2
				continue
			}
			return i + 1, true
		default:
			i++
		}
	}
	return len(s), false
}

// lexSQL splits s into tokens. Comments are skipped and recorded. It never
// fails: unterminated strings and comments extend to the end of s.
func lexSQL(s string, o lexOpts, out *lexed) {
	reserveTokens(out, len(s))
	i := 0
	if o.startQuote != 0 {
		end, closed := scanQuoted(s, 0, o.startQuote, o.backslash)
		out.toks = append(out.toks, token{kind: tkStr, open: !closed, end: offset(end)})
		if !closed {
			out.unterminated = o.startQuote
			return
		}
		i = end
	}
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '-' && i+1 < len(s) && s[i+1] == '-' && (!o.mysqlDash || i+2 >= len(s) || s[i+2] <= ' '):
			j := i + 2
			for j < len(s) && s[j] != '\n' && s[j] != '\r' {
				j++
			}
			out.comments = append(out.comments, comment{start: i, end: j, closed: true, before: len(out.toks)})
			i = j
		case c == '#' && o.hash && !hashOperator(s, i, out):
			j := i + 1
			for j < len(s) && s[j] != '\n' && s[j] != '\r' {
				j++
			}
			out.comments = append(out.comments, comment{start: i, end: j, closed: true, before: len(out.toks)})
			i = j
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			j := i + 2
			closed := false
			for j+1 < len(s) {
				if s[j] == '*' && s[j+1] == '/' {
					closed = true
					break
				}
				j++
			}
			end := len(s)
			if closed {
				end = j + 2
			}
			out.comments = append(out.comments, comment{start: i, end: end, block: true, closed: closed, before: len(out.toks)})
			i = end
		case c == '\'':
			start := i
			bs := o.backslash
			if n := len(out.toks); n > 0 {
				if p := out.toks[n-1]; p.kind == tkWord && int(p.end) == i && p.end-p.start == 1 {
					switch s[p.start] {
					case 'N', 'n', 'X', 'x', 'B', 'b', 'Q', 'q':
						start = int(p.start)
						out.toks = out.toks[:n-1]
					case 'E', 'e':
						start = int(p.start)
						bs = true
						out.toks = out.toks[:n-1]
					}
				}
			}
			end, closed := scanQuoted(s, i+1, '\'', bs)
			out.toks = append(out.toks, token{kind: tkStr, open: !closed, start: offset(start), end: offset(end)})
			if !closed {
				out.unterminated = '\''
			}
			i = end
		case c == '"' || c == '`':
			end, closed := scanQuoted(s, i+1, c, o.backslash && c == '"')
			out.toks = append(out.toks, token{kind: tkQIdent, open: !closed, start: offset(i), end: offset(end)})
			if !closed && c == '"' {
				out.unterminated = '"'
			}
			i = end
		case c == '[':
			// T-SQL [identifier]; a subscript such as a[1] stays punctuation.
			if end := bracketIdentEnd(s, i, out); end > 0 {
				out.toks = append(out.toks, newToken(tkQIdent, i, end))
				i = end
			} else {
				out.toks = append(out.toks, newToken(tkPunct, i, i+1))
				i++
			}
		case c == '$':
			if i+1 < len(s) && digit(s[i+1]) {
				j := i + 1
				for j < len(s) && digit(s[j]) {
					j++
				}
				out.toks = append(out.toks, newToken(tkParam, i, j))
				i = j
				continue
			}
			// Dollar-quoted bodies were blanked by stripDollarQuotedStrings where
			// every interpretation agrees; an ambiguous opener stays code.
			out.toks = append(out.toks, newToken(tkOp, i, i+1))
			i++
		case wordStart(c) || (c == '@' && i+1 < len(s) && (wordStart(s[i+1]) || s[i+1] == '@')) ||
			(c == '#' && i+1 < len(s) && wordStart(s[i+1])):
			j := i + 1
			for j < len(s) && (wordPart(s[j]) || s[j] == '@' && c == '@') {
				j++
			}
			tk := newToken(tkWord, i, j)
			tk.kw = keywordID(s[i:j])
			if tk.kw != kwNone {
				out.kwSeen |= 1 << tk.kw
			}
			out.toks = append(out.toks, tk)
			i = j
		case digit(c) || c == '.' && i+1 < len(s) && digit(s[i+1]) && !prevIsOperand(out, i):
			j := i + 1
			for j < len(s) {
				d := s[j]
				switch {
				case digit(d) || d >= 'a' && d <= 'z' || d >= 'A' && d <= 'Z' || d == '_' || d == '.':
					j++
				case (d == '+' || d == '-') && (s[j-1] == 'e' || s[j-1] == 'E') && !hexLiteral(s[i:j]):
					j++
				default:
					goto numDone
				}
			}
		numDone:
			out.toks = append(out.toks, newToken(tkNum, i, j))
			i = j
		case c == '?':
			out.toks = append(out.toks, newToken(tkParam, i, i+1))
			i++
		case c == ':' && i+1 < len(s) && wordStart(s[i+1]) && !prevIsOperand(out, i):
			j := i + 1
			for j < len(s) && wordPart(s[j]) {
				j++
			}
			out.toks = append(out.toks, newToken(tkParam, i, j))
			i = j
		case c == '(' || c == ')' || c == ',' || c == ';' || c == '.' || c == '{' || c == '}' || c == ']':
			out.toks = append(out.toks, newToken(tkPunct, i, i+1))
			i++
		default:
			n := operatorLen(s, i)
			out.toks = append(out.toks, newToken(tkOp, i, i+n))
			i += n
		}
	}
}

func hexLiteral(s string) bool {
	return len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')
}

// prevIsOperand reports whether the previous token ends an operand, so a
// following '.', ':' or '[' continues it instead of starting a new token.
func prevIsOperand(out *lexed, i int) bool {
	n := len(out.toks)
	if n == 0 {
		return false
	}
	p := out.toks[n-1]
	if int(p.end) != i {
		return false
	}
	switch p.kind {
	case tkWord, tkNum, tkQIdent, tkStr, tkParam:
		return true
	}
	return false
}

// bracketIdentEnd returns the end of a T-SQL [identifier] starting at s[i], or
// 0 when '[' is a subscript or has no closing bracket on the same line.
func bracketIdentEnd(s string, i int, out *lexed) int {
	if n := len(out.toks); n > 0 {
		p := out.toks[n-1]
		if int(p.end) == i && (p.kind == tkWord || p.kind == tkNum || p.kind == tkQIdent ||
			p.kind == tkPunct && (s[p.start] == ')' || s[p.start] == ']')) {
			return 0
		}
	}
	for j := i + 1; j < len(s) && j < i+130; j++ {
		switch s[j] {
		case ']':
			if j+1 < len(s) && s[j+1] == ']' {
				j++
				continue
			}
			return j + 1
		case '\n', '\r', '[':
			return 0
		}
	}
	return 0
}

// operatorLen returns the length of the operator that starts at s[i].
func operatorLen(s string, i int) int {
	if i+2 < len(s) {
		switch s[i : i+3] {
		case "<=>", "->>", "!~*", "#>>":
			return 3
		}
	}
	if i+1 < len(s) {
		switch s[i : i+2] {
		case "<=", ">=", "<>", "!=", "==", "||", "&&", "::", ":=", "->", "<<", ">>", "!~", "~*", "**", "=>", "@>", "<@", "#>", "?|", "?&":
			return 2
		}
	}
	return 1
}

// punct reports whether token i is the punctuation byte c.
func (l *lexed) punct(s string, i int, c byte) bool {
	return i >= 0 && i < len(l.toks) && l.toks[i].kind == tkPunct && s[l.toks[i].start] == c
}

// op reports whether token i is exactly the operator op.
func (l *lexed) op(s string, i int, op string) bool {
	return i >= 0 && i < len(l.toks) && l.toks[i].kind == tkOp && s[l.toks[i].start:l.toks[i].end] == op
}

// word reports whether token i is the keyword k.
func (l *lexed) word(i int, k kwID) bool {
	return i >= 0 && i < len(l.toks) && l.toks[i].kind == tkWord && l.toks[i].kw == k
}

// kwID identifies the keywords the scanner analyzes.
type kwID uint8

const (
	kwNone kwID = iota
	kwOr
	kwAnd
	kwNot
	kwWhere
	kwHaving
	kwOn
	kwWhen
	kwSet
	kwUpdate
	kwAlter
	kwKey
	kwBegin
	kwEnd
	kwCase
	kwIf
	kwLoop
	kwWhile
	kwRepeat
	kwFor
	kwSelect
	kwUnion
	kwAll
	kwDistinct
	kwFrom
	kwJoin
	kwNull
	kwTrue
	kwFalse
	kwLike
	kwIlike
	kwBetween
	kwIn
	kwIs
	kwDeclare
	kwCreate
	kwDrop
	kwDelete
	kwInsert
	kwTruncate
	kwExec
	kwExecute
	kwTransaction
	kwTran
	kwWork
	kwTry
	kwCatch
	kwAs
	kwEscape
	kwOrder
	kwGroup
	kwLimit
	kwOffset
	kwFetch
	kwReturning
	kwThen
	kwElse
	kwProcedure
	kwFunction
	kwTrigger
	kwPackage
	kwQualify
	kwPrewhere
	kwDelimiter
	kwInto
	kwWith
	kwValues
	kwIntersect
	kwExcept
	kwMinus
)

var keywordTable = map[string]kwID{
	"or": kwOr, "and": kwAnd, "not": kwNot, "where": kwWhere, "having": kwHaving,
	"on": kwOn, "when": kwWhen, "set": kwSet, "update": kwUpdate, "alter": kwAlter,
	"key": kwKey, "begin": kwBegin, "end": kwEnd, "case": kwCase, "if": kwIf,
	"loop": kwLoop, "while": kwWhile, "repeat": kwRepeat, "for": kwFor,
	"select": kwSelect, "union": kwUnion, "all": kwAll, "distinct": kwDistinct,
	"from": kwFrom, "join": kwJoin, "null": kwNull, "true": kwTrue, "false": kwFalse,
	"like": kwLike, "ilike": kwIlike, "between": kwBetween, "in": kwIn, "is": kwIs,
	"declare": kwDeclare, "create": kwCreate, "drop": kwDrop, "delete": kwDelete,
	"insert": kwInsert, "truncate": kwTruncate, "exec": kwExec, "execute": kwExecute,
	"transaction": kwTransaction, "tran": kwTran, "work": kwWork, "try": kwTry,
	"catch": kwCatch, "as": kwAs, "escape": kwEscape, "order": kwOrder, "group": kwGroup,
	"limit": kwLimit, "offset": kwOffset, "fetch": kwFetch, "returning": kwReturning,
	"then": kwThen, "else": kwElse, "procedure": kwProcedure, "function": kwFunction,
	"trigger": kwTrigger, "package": kwPackage, "qualify": kwQualify, "prewhere": kwPrewhere,
	"delimiter": kwDelimiter, "into": kwInto, "with": kwWith, "values": kwValues,
	"intersect": kwIntersect, "except": kwExcept, "minus": kwMinus,
}

// kwEntry is one keyword in keywordIndex.
type kwEntry struct {
	word string
	id   kwID
}

// keywordIndex buckets keywordTable by length and first letter, so the lexer
// finds a keyword with a few byte comparisons instead of a map lookup.
var keywordIndex = func() (idx [12][26][]kwEntry) {
	for w, id := range keywordTable {
		b := &idx[len(w)][w[0]-'a']
		*b = append(*b, kwEntry{w, id})
	}
	return idx
}()

// keywordID returns the keyword for the identifier w, ignoring ASCII case.
func keywordID(w string) kwID {
	if len(w) < 2 || len(w) > 11 {
		return kwNone
	}
	c := w[0] | 0x20
	if c < 'a' || c > 'z' {
		if w[0] >= 0x80 {
			return keywordIDFold(w)
		}
		return kwNone
	}
	for _, e := range keywordIndex[len(w)][c-'a'] {
		if equalFoldLower(w, e.word) {
			return e.id
		}
	}
	for i := 1; i < len(w); i++ {
		if w[i] >= 0x80 {
			return keywordIDFold(w)
		}
	}
	return kwNone
}

// keywordIDFold handles a word with non-ASCII bytes: only the letters that
// fold to ASCII (U+017F, U+212A) can still spell a keyword.
func keywordIDFold(w string) kwID {
	if f := asciiFold(w); isASCII(f) && f != w {
		return keywordID(f)
	}
	return kwNone
}

// equalFoldLower reports whether w equals the lower-case ASCII word kw,
// ignoring ASCII case in w. A non-ASCII byte in w never matches.
func equalFoldLower(w, kw string) bool {
	if len(w) != len(kw) {
		return false
	}
	for i := 0; i < len(w); i++ {
		c := w[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != kw[i] {
			return false
		}
	}
	return true
}

// asciiFold lowercases w and maps the non-ASCII letters that fold to ASCII
// (U+017F long s, U+212A Kelvin sign) so obfuscated keywords still match. A
// word with any other non-ASCII byte comes back unchanged and matches nothing.
func asciiFold(w string) string {
	var b strings.Builder
	for _, r := range w {
		switch {
		case r == '\u017f':
			r = 's'
		case r == '\u212a':
			r = 'k'
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// lookupFold looks w up in m ignoring ASCII case without allocating.
func lookupFold[V any](m map[string]V, w string) (V, bool) {
	var buf [40]byte
	if len(w) > len(buf) {
		var zero V
		return zero, false
	}
	for i := 0; i < len(w); i++ {
		c := w[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		} else if c >= 0x80 {
			var zero V
			if f := asciiFold(w); isASCII(f) {
				v, ok := m[f]
				return v, ok
			}
			return zero, false
		}
		buf[i] = c
	}
	v, ok := m[string(buf[:len(w)])]
	return v, ok
}

// hashOperator reports whether the # at s[i] belongs to a PostgreSQL operator
// (#>, #>>, #-, <#>) instead of starting a MySQL comment.
func hashOperator(s string, i int, out *lexed) bool {
	if i+1 < len(s) && (s[i+1] == '>' || s[i+1] == '-') {
		return true
	}
	if n := len(out.toks); n > 0 && out.toks[n-1].kind == tkOp && int(out.toks[n-1].end) == i && s[i-1] == '<' {
		return true
	}
	return false
}

// isASCII reports whether s holds only ASCII bytes.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
