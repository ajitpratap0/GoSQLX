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
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/internal/credmask"
)

// constKind classifies a constant operand of a comparison.
type constKind uint8

const (
	ckNone  constKind = iota
	ckNum             // number (also TRUE and FALSE)
	ckStr             // string literal
	ckNull            // NULL
	ckIdent           // column reference
)

// constVal is a constant operand: a literal, or a column reference that can
// only be compared with itself.
type constVal struct {
	kind constKind
	num  float64
	str  string // string literal content, or the lower-cased column path
	// spanLo and spanHi are the token span of a column path found by the text
	// scanner whose normalized text differs from its source (quotes, upper
	// case, spacing); str is then empty. spanHi is 0 otherwise.
	spanLo, spanHi int32
	// doubled marks a string literal whose str still holds its doubled
	// quotes ('') because no comparison has needed its content yet.
	doubled bool
}

// unescaped returns v with a doubled-quote string literal's content resolved.
func (v constVal) unescaped() constVal {
	if v.doubled {
		v.str, v.doubled = strings.ReplaceAll(v.str, "''", "'"), false
	}
	return v
}

// cmpConst evaluates "a op b" for constant operands. known is false when the
// outcome depends on data (column references) or on NULL.
func cmpConst(a constVal, op string, b constVal) (result, known bool) {
	if a.kind == ckNull || b.kind == ckNull || a.kind == ckNone || b.kind == ckNone {
		return false, false
	}
	if a.kind == ckIdent || b.kind == ckIdent {
		return cmpIdent(a.kind == ckIdent && b.kind == ckIdent && a.str == b.str, op)
	}
	a, b = a.unescaped(), b.unescaped()
	var c int
	switch {
	case a.kind == ckNum && b.kind == ckNum:
		c = cmpFloat(a.num, b.num)
	case a.kind == ckStr && b.kind == ckStr:
		c = strings.Compare(strings.ToLower(a.str), strings.ToLower(b.str))
	default:
		// A number against a string compares numerically (MySQL, SQLite and
		// SQL Server coerce); a string that is not a number is not a constant.
		x, y := a, b
		if x.kind == ckStr {
			f, err := strconv.ParseFloat(strings.TrimSpace(x.str), 64)
			if err != nil {
				return false, false
			}
			x = constVal{kind: ckNum, num: f}
		}
		if y.kind == ckStr {
			f, err := strconv.ParseFloat(strings.TrimSpace(y.str), 64)
			if err != nil {
				return false, false
			}
			y = constVal{kind: ckNum, num: f}
		}
		c = cmpFloat(x.num, y.num)
	}
	switch op {
	case "=", "==", "<=>":
		return c == 0, true
	case "<>", "!=":
		return c != 0, true
	case "<":
		return c < 0, true
	case ">":
		return c > 0, true
	case "<=":
		return c <= 0, true
	case ">=":
		return c >= 0, true
	}
	return false, false
}

// cmpIdent evaluates "a op b" where an operand is a column reference: only a
// column compared with itself (same) has a known outcome.
func cmpIdent(same bool, op string) (result, known bool) {
	if same {
		switch op {
		case "=", "==", "<=>", ">=", "<=":
			return true, true
		case "<>", "!=", "<", ">":
			return false, true
		}
	}
	return false, false
}

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// likeConst evaluates "a LIKE pattern" for string constants; % matches any run
// and _ any one character. The comparison ignores case.
func likeConst(a, pattern string) bool {
	return likeMatch(strings.ToLower(a), strings.ToLower(pattern))
}

func likeMatch(s, p string) bool {
	for len(p) > 0 {
		switch p[0] {
		case '%':
			for len(p) > 0 && p[0] == '%' {
				p = p[1:]
			}
			if p == "" {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if likeMatch(s[i:], p) {
					return true
				}
			}
			return false
		case '_':
			if s == "" {
				return false
			}
			_, w := firstRune(s)
			s, p = s[w:], p[1:]
		default:
			if s == "" || s[0] != p[0] {
				return false
			}
			s, p = s[1:], p[1:]
		}
	}
	return s == ""
}

func firstRune(s string) (rune, int) { return utf8.DecodeRuneInString(s) }

// termResult describes a constant boolean term found in a token stream.
type termResult struct {
	end   int  // index of the first token after the term
	value bool // the term is always true; otherwise it is always false
	bare  bool // the term is a lone TRUE, FALSE or number
	// plain is set for a comparison or TRUE: the forms a MySQL "||" (logical
	// OR) can connect without being read as string concatenation.
	plain bool
	// inLo and inHi are the token span of the term without the parentheses
	// that enclose it.
	inLo, inHi int
}

// operandAt parses a constant operand at token i: a signed number, string,
// TRUE/FALSE/NULL, or a column path. It returns the index after the operand.
func (t *textScan) operandAt(i, hi int) (constVal, int, bool) {
	a, j, ok := t.primaryAt(i, hi)
	if !ok || a.kind != ckNum {
		return a, j, ok
	}
	// Fold "1+1" and "2*3" when every operator has the same precedence, so
	// that no precedence rule is needed.
	l, s := t.l, t.sql
	var first byte
	for j < hi && l.toks[j].kind == tkOp && l.toks[j].end-l.toks[j].start == 1 {
		op := s[l.toks[j].start]
		if op != '+' && op != '-' && op != '*' {
			break
		}
		if first == 0 {
			first = op
		} else if (first == '*') != (op == '*') {
			return constVal{}, i, false
		}
		b, k, ok := t.primaryAt(j+1, hi)
		if !ok || b.kind != ckNum {
			return constVal{}, i, false
		}
		switch op {
		case '+':
			a.num += b.num
		case '-':
			a.num -= b.num
		default:
			a.num *= b.num
		}
		j = k
	}
	return a, j, true
}

// primaryAt parses a single constant operand: see operandAt.
func (t *textScan) primaryAt(i, hi int) (constVal, int, bool) {
	l, s := t.l, t.sql
	if i >= hi {
		return constVal{}, i, false
	}
	tk := l.toks[i]
	switch tk.kind {
	case tkOp:
		if tk.end-tk.start == 1 && (s[tk.start] == '-' || s[tk.start] == '+') && i+1 < hi && l.toks[i+1].kind == tkNum && l.toks[i+1].start == tk.end {
			v, ok := parseNumber(s[l.toks[i+1].start:l.toks[i+1].end])
			if !ok {
				return constVal{}, i, false
			}
			if s[tk.start] == '-' {
				v = -v
			}
			return constVal{kind: ckNum, num: v}, i + 2, true
		}
	case tkNum:
		v, ok := parseNumber(s[tk.start:tk.end])
		if !ok {
			return constVal{}, i, false
		}
		return constVal{kind: ckNum, num: v}, i + 1, true
	case tkPunct:
		// "(1)": a parenthesised literal.
		if s[tk.start] == '(' && i+2 < hi && l.punct(s, i+2, ')') {
			if in := l.toks[i+1]; in.kind == tkNum || in.kind == tkStr {
				if v, j, ok := t.primaryAt(i+1, hi); ok && j == i+2 {
					return v, i + 3, true
				}
			}
		}
	case tkStr:
		str, doubled := stringContentRaw(s[tk.start:tk.end])
		return constVal{kind: ckStr, str: str, doubled: doubled}, i + 1, true
	case tkWord:
		switch tk.kw {
		case kwTrue:
			return constVal{kind: ckNum, num: 1}, i + 1, true
		case kwFalse:
			return constVal{kind: ckNum, num: 0}, i + 1, true
		case kwNull:
			return constVal{kind: ckNull}, i + 1, true
		}
		if tk.kw != kwNone && !identLikeKeyword(tk.kw) {
			return constVal{}, i, false
		}
		return t.columnPath(i, hi)
	case tkQIdent:
		return t.columnPath(i, hi)
	}
	return constVal{}, i, false
}

// columnPath parses a (possibly qualified) column reference at token i. The
// result records the token span of the path rather than building its
// normalized text, which only a comparison of two paths needs (samePath).
func (t *textScan) columnPath(i, hi int) (constVal, int, bool) {
	l, s := t.l, t.sql
	if v, j, ok := t.plainColumnPath(i, hi); ok {
		return v, j, true
	}
	j := i
	for {
		if j >= hi || l.toks[j].kind != tkWord && l.toks[j].kind != tkQIdent {
			return constVal{}, i, false
		}
		j++
		if l.punct(s, j, '.') && j+1 < hi {
			j++
			continue
		}
		break
	}
	if l.punct(s, j, '(') {
		return constVal{}, i, false // function call
	}
	return constVal{kind: ckIdent, spanLo: int32(i), spanHi: int32(j)}, j, true
}

// cmpConst is cmpConst for operands of this text: column paths recorded as a
// token span are compared by their normalized text.
func (t *textScan) cmpConst(a constVal, op string, b constVal) (result, known bool) {
	if a.spanHi == 0 && b.spanHi == 0 || a.kind != ckIdent || b.kind != ckIdent {
		return cmpConst(a, op, b)
	}
	return cmpIdent(t.samePath(a, b), op)
}

// samePath reports whether two column paths have the same normalized text:
// each part lower-cased with its quotes trimmed, the parts joined by ".".
func (t *textScan) samePath(a, b constVal) bool {
	l := t.l
	l.pathA = t.appendPath(l.pathA[:0], a)
	l.pathB = t.appendPath(l.pathB[:0], b)
	return string(l.pathA) == string(l.pathB)
}

// appendPath appends the normalized text of the column path v to buf.
func (t *textScan) appendPath(buf []byte, v constVal) []byte {
	if v.spanHi == 0 {
		return append(buf, v.str...)
	}
	l, s := t.l, t.sql
	for k := int(v.spanLo); k < int(v.spanHi); k++ {
		tk := l.toks[k]
		if tk.kind != tkWord && tk.kind != tkQIdent {
			buf = append(buf, '.')
			continue
		}
		buf = appendLowerASCIIOrFold(buf, strings.Trim(s[tk.start:tk.end], "\"`[]"))
	}
	return buf
}

// plainColumnPath is the allocation-free form of columnPath for the common
// case: unquoted lower-case parts written without spaces ("o.id"), whose
// normalized path is the source text itself. ok is false when columnPath must
// build the path (quotes, upper case, spacing) or the operand is not a column.
func (t *textScan) plainColumnPath(i, hi int) (constVal, int, bool) {
	l, s := t.l, t.sql
	j := i
	for {
		if j >= hi || l.toks[j].kind != tkWord {
			return constVal{}, i, false
		}
		w := s[l.toks[j].start:l.toks[j].end]
		for k := 0; k < len(w); k++ {
			if c := w[k]; c >= 'A' && c <= 'Z' || c >= 0x80 {
				return constVal{}, i, false
			}
		}
		j++
		if l.punct(s, j, '.') && j+1 < hi {
			if l.toks[j].start != l.toks[j-1].end || l.toks[j+1].start != l.toks[j].end {
				return constVal{}, i, false
			}
			j++
			continue
		}
		break
	}
	if l.punct(s, j, '(') {
		return constVal{}, i, false // function call: columnPath rejects it too
	}
	return constVal{kind: ckIdent, str: s[l.toks[i].start:l.toks[j-1].end]}, j, true
}

// identLikeKeyword reports whether a keyword token may still be a column name.
func identLikeKeyword(k kwID) bool {
	switch k {
	case kwKey, kwWork, kwTran, kwTry, kwCatch, kwLoop, kwRepeat, kwOffset, kwPackage, kwDelimiter, kwTransaction:
		return true
	}
	return false
}

func parseNumber(w string) (float64, bool) {
	if hexLiteral(w) {
		v, err := strconv.ParseUint(w[2:], 16, 64)
		return float64(v), err == nil
	}
	w = strings.TrimRight(w, "lLfFdD")
	v, err := strconv.ParseFloat(w, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

// stringContentRaw returns the text between the quotes of a string token
// without collapsing doubled quotes, and whether it holds any (”) for
// constVal.unescaped to collapse. Dollar-quoted bodies and unterminated
// strings return what is present.
func stringContentRaw(w string) (string, bool) {
	i := strings.IndexByte(w, '\'')
	if i < 0 {
		return "", false
	}
	w = w[i+1:]
	w = strings.TrimSuffix(w, "'")
	return w, strings.Contains(w, "''")
}

var comparisonOps = map[string]bool{"=": true, "==": true, "<>": true, "!=": true, "<": true, ">": true, "<=": true, ">=": true, "<=>": true}

// continuationOps are operators that extend an operand into a larger
// expression, so a pair next to them is not a whole comparison.
var continuationOps = map[string]bool{
	"+": true, "-": true, "*": true, "/": true, "%": true, "%%": true, "|": true, "&": true, "^": true,
	"<<": true, ">>": true, "::": true, "**": true, "->": true, "->>": true, "~": true,
}

// maxTermDepth bounds the nesting of NOT and parentheses that constant folding
// follows, so that a hostile run of "(((" costs a constant per token.
// Plain parentheses may nest deeper: connectors peels them.
const maxTermDepth = 8

// constChainAt folds the constant terms joined by AND that start at token i:
// "1=1", "1=1 AND NOT 1=2". It stops before the first AND whose right side is
// not constant. With whole unset it also stops before a constant-false term,
// so that the result describes the leading constant-true terms.
func (t *textScan) constChainAt(i, hi, depth int, whole bool) (termResult, bool) {
	res, ok := t.constFactorAt(i, hi, depth)
	if !ok || !whole && !res.value {
		return res, ok
	}
	for t.isAnd(res.end, hi) {
		n, ok := t.constFactorAt(res.end+1, hi, depth)
		if !ok || !whole && !n.value {
			break
		}
		res = termResult{
			end: n.end, value: res.value && n.value, bare: res.bare && n.bare,
			plain: res.plain && n.plain, inLo: i, inHi: n.end,
		}
	}
	return res, true
}

// constFactorAt folds one constant operand of AND at token i: a comparison or
// lone constant (constTermAt), its negation, or a parenthesised group.
func (t *textScan) constFactorAt(i, hi, depth int) (termResult, bool) {
	l, s := t.l, t.sql
	if i >= hi || depth >= maxTermDepth {
		return termResult{}, false
	}
	tk := l.toks[i]
	switch {
	case tk.kind == tkWord && tk.kw == kwNot:
		// NOT binds looser than a comparison: NOT 1=2 is NOT (1=2).
		// A run of NOT is one level, so its length cannot hide a constant.
		j := i + 1
		for j < hi && l.word(j, kwNot) {
			j++
		}
		r, ok := t.constFactorAt(j, hi, depth+1)
		return termResult{end: r.end, value: r.value != ((j-i)%2 == 1), plain: true, inLo: i, inHi: r.end}, ok
	case l.op(s, i, "!"):
		// "!" binds tighter than a comparison, so only a lone constant or a
		// group is its operand.
		r, ok := t.constFactorAt(i+1, hi, depth+1)
		if !ok || !r.bare && !l.punct(s, i+1, '(') || t.termContinues(r.end, hi, true) {
			return termResult{}, false
		}
		return termResult{end: r.end, value: !r.value, plain: true, inLo: i, inHi: r.end}, true
	}
	if r, ok := t.constTermAt(i, hi); ok {
		return r, true
	}
	if !l.punct(s, i, '(') {
		return termResult{}, false
	}
	r, ok := t.constChainAt(i+1, hi, depth+1, true)
	if !ok || r.end >= hi || !l.punct(s, r.end, ')') || t.termContinues(r.end+1, hi, true) {
		return termResult{}, false
	}
	r.end++
	return r, true
}

// termContinues reports whether token end extends the term before it into a
// larger expression. group is set for a parenthesised term, which a comparison
// operator extends as well.
func (t *textScan) termContinues(end, hi int, group bool) bool {
	if end >= hi {
		return false
	}
	n := t.l.toks[end]
	switch n.kind {
	case tkOp:
		op := t.sql[n.start:n.end]
		return continuationOps[op] || group && comparisonOps[op]
	case tkPunct:
		c := t.sql[n.start]
		return c == '(' || c == '.' || c == '['
	case tkWord:
		// "1 = 1 IS NULL" and "1 = 1 IN (...)" continue the comparison.
		return n.kw == kwIs || n.kw == kwIn || n.kw == kwLike || n.kw == kwBetween || group && (n.kw == kwNot || n.kw == kwIlike)
	}
	return false
}

// isAnd reports whether token i is AND or MySQL's && spelling of it.
func (t *textScan) isAnd(i, hi int) bool {
	return i >= 0 && i < hi && (t.l.word(i, kwAnd) || t.l.op(t.sql, i, "&&"))
}

// constTermAt evaluates the comparison, predicate or lone constant that starts
// at token i. ok is false when it is not constant. hi bounds the statement.
func (t *textScan) constTermAt(i, hi int) (termResult, bool) {
	l, s := t.l, t.sql
	a, j, ok := t.operandAt(i, hi)
	if !ok {
		return termResult{}, false
	}
	var end int
	var value bool
	bare, plain := false, false
	switch {
	case j < hi && l.toks[j].kind == tkOp && comparisonOps[s[l.toks[j].start:l.toks[j].end]]:
		op := s[l.toks[j].start:l.toks[j].end]
		b, k, ok := t.operandAt(j+1, hi)
		if !ok {
			return termResult{}, false
		}
		v, known := t.cmpConst(a, op, b)
		if !known {
			return termResult{}, false
		}
		end, value, plain = k, v, true
	case j < hi && l.toks[j].kind == tkWord && (l.toks[j].kw == kwLike || l.toks[j].kw == kwIlike ||
		l.toks[j].kw == kwBetween || l.toks[j].kw == kwIn ||
		l.toks[j].kw == kwNot && j+1 < hi && (l.word(j+1, kwLike) || l.word(j+1, kwIlike) || l.word(j+1, kwBetween) || l.word(j+1, kwIn))):
		neg := l.toks[j].kw == kwNot
		k := j
		if neg {
			k++
		}
		if a.kind != ckNum && a.kind != ckStr {
			return termResult{}, false
		}
		switch {
		case l.word(k, kwLike) || l.word(k, kwIlike):
			b, e, ok := t.operandAt(k+1, hi)
			if !ok || b.kind != ckStr || a.kind != ckStr && a.kind != ckNum {
				return termResult{}, false
			}
			a, b = a.unescaped(), b.unescaped()
			subject := a.str
			if a.kind == ckNum {
				subject = strconv.FormatFloat(a.num, 'f', -1, 64)
			}
			end, value = e, likeConst(subject, b.str) != neg
		case l.word(k, kwBetween):
			lo2, e1, ok := t.operandAt(k+1, hi)
			if !ok || !l.word(e1, kwAnd) {
				return termResult{}, false
			}
			hi2, e2, ok := t.operandAt(e1+1, hi)
			if !ok {
				return termResult{}, false
			}
			ge, k1 := t.cmpConst(a, ">=", lo2)
			le, k2 := t.cmpConst(a, "<=", hi2)
			if !k1 || !k2 {
				return termResult{}, false
			}
			end, value = e2, (ge && le) != neg
		case l.word(k, kwIn):
			if !l.punct(s, k+1, '(') {
				return termResult{}, false
			}
			found := false
			m := k + 2
			for {
				v, e, ok := t.operandAt(m, hi)
				if !ok || v.kind != ckNum && v.kind != ckStr {
					return termResult{}, false
				}
				if eq, known := t.cmpConst(a, "=", v); known && eq {
					found = true
				}
				m = e
				if l.punct(s, m, ',') {
					m++
					continue
				}
				break
			}
			if !l.punct(s, m, ')') {
				return termResult{}, false
			}
			end, value = m+1, found != neg
		}
	case j < hi && l.word(j, kwIs):
		k := j + 1
		neg := l.word(k, kwNot)
		if neg {
			k++
		}
		if !l.word(k, kwNull) || a.kind == ckIdent {
			return termResult{}, false
		}
		end, value = k+1, (a.kind == ckNull) != neg
	default:
		// A lone TRUE, FALSE or number.
		word := l.toks[i].kind == tkWord
		if a.kind != ckNum || !(word || l.toks[i].kind == tkNum && j == i+1) {
			return termResult{}, false
		}
		end, value, bare, plain = j, a.num != 0, true, word
	}
	if t.termContinues(end, hi, false) {
		return termResult{}, false
	}
	return termResult{end: end, value: value, bare: bare, plain: plain, inLo: i, inHi: end}, true
}

// predicateOpeners may precede a boolean term directly.
func predicateOpener(k kwID) bool {
	switch k {
	case kwOr, kwAnd, kwNot, kwWhere, kwHaving, kwOn, kwWhen, kwIf, kwWhile, kwThen, kwElse, kwQualify, kwPrewhere, kwSelect:
		return true
	}
	return false
}

// termStartOK reports whether a boolean term may begin at token i. The AND
// before it may still be the one of "x BETWEEN a AND b" (termContext).
func (t *textScan) termStartOK(i, lo int) bool {
	l, s := t.l, t.sql
	if i <= lo {
		return true
	}
	p := l.toks[i-1]
	switch p.kind {
	case tkPunct:
		c := s[p.start]
		return c == '(' || c == ',' || c == ';'
	case tkWord:
		return predicateOpener(p.kw)
	case tkOp:
		w := s[p.start:p.end]
		return w == "||" || w == "&&"
	}
	return false
}

// termFrame is one open "(" or CASE of the text before a token.
type termFrame struct {
	between bool // a BETWEEN waits for its AND
	isCase  bool // opened by CASE, closed by END
	// value: the tokens compute a value (a select list, a THEN or ELSE
	// result) rather than a condition.
	value bool
}

// termContext tracks, token by token, what precedes a possible boolean term.
type termContext struct {
	top   termFrame
	stack []termFrame
	// betweenAnd: the last token is the AND of "x BETWEEN a AND b".
	betweenAnd bool
	// filterOrAnd: only NOT, "!" and "(" stand between the next token and a
	// WHERE, HAVING, QUALIFY, PREWHERE, AND or &&. Without an OR connector a
	// term is only reported there.
	filterOrAnd bool
}

// step advances the context over token i.
func (c *termContext) step(t *textScan, i int) {
	tk := &t.l.toks[i]
	reach := false
	c.betweenAnd = false
	switch tk.kind {
	case tkPunct:
		switch t.sql[tk.start] {
		case '(':
			reach = c.filterOrAnd
			c.push(termFrame{value: c.top.value})
		case ')':
			for c.pop() {
			}
		case ';':
			c.top, c.stack = termFrame{}, c.stack[:0]
		}
	case tkOp:
		switch t.sql[tk.start:tk.end] {
		case "&&":
			reach = !c.top.value
		case "!":
			reach = c.filterOrAnd
		}
	case tkWord:
		switch tk.kw {
		case kwBetween:
			c.top.between = true
		case kwAnd:
			c.betweenAnd = c.top.between
			c.top.between = false
			reach = !c.betweenAnd && !c.top.value
		case kwWhere, kwHaving, kwQualify, kwPrewhere:
			c.top.between, c.top.value = false, false
			reach = true
		case kwOr:
			c.top.between = false
		case kwOn, kwWhen, kwFrom:
			c.top.between, c.top.value = false, false
		case kwSelect, kwThen, kwElse:
			c.top.between, c.top.value = false, true
		case kwNot:
			reach = c.filterOrAnd
		case kwCase:
			c.push(termFrame{isCase: true})
		case kwEnd:
			if c.top.isCase {
				c.pop()
			}
		}
	}
	c.filterOrAnd = reach
}

func (c *termContext) push(f termFrame) {
	c.stack = append(c.stack, c.top)
	c.top = f
}

// pop closes the innermost frame and reports whether it was a CASE, which a
// ")" closes together with the parenthesis around it.
func (c *termContext) pop() (wasCase bool) {
	n := len(c.stack)
	if n == 0 {
		c.top = termFrame{}
		return false
	}
	wasCase = c.top.isCase
	c.top, c.stack = c.stack[n-1], c.stack[:n-1]
	return wasCase
}

// setContext marks tokens inside assignment lists (UPDATE ... SET, ON DUPLICATE
// KEY UPDATE, ClickHouse ALTER ... UPDATE): a comparison-shaped "a = a" there
// is an assignment, not a predicate. The result is scratch space of t.l, valid
// until the next call.
func (t *textScan) setContext(lo, hi int) []bool {
	l := t.l
	if l.kwSeen&(1<<kwSet|1<<kwUpdate) == 0 {
		return nil
	}
	in := l.assign[:0]
	if cap(in) < hi-lo {
		in = make([]bool, hi-lo)
	}
	in = in[:hi-lo]
	stack := l.assignStack[:0]
	cur := false
	sawAlter := false
	for i := lo; i < hi; i++ {
		tk := l.toks[i]
		in[i-lo] = cur
		switch tk.kind {
		case tkPunct:
			switch t.sql[tk.start] {
			case '(':
				stack = append(stack, cur)
				cur = false
			case ')':
				if n := len(stack); n > 0 {
					cur = stack[n-1]
					stack = stack[:n-1]
				}
			case ';':
				cur, sawAlter = false, false
			}
		case tkWord:
			switch tk.kw {
			case kwAlter:
				sawAlter = true
			case kwSet:
				onAction := i >= lo+2 && (l.word(i-1, kwUpdate) || l.word(i-1, kwDelete)) && l.word(i-2, kwOn)
				if !onAction {
					cur = true
				}
			case kwUpdate:
				if l.word(i-1, kwKey) || sawAlter {
					cur = true
				}
			case kwWhere, kwFrom, kwReturning, kwHaving, kwOrder, kwGroup, kwLimit, kwOn, kwWhen, kwSelect, kwInto, kwWith:
				cur = false
			}
		}
	}
	l.assign, l.assignStack = in, stack[:0]
	return in
}

// connectors returns the tokens that enclose the term [a, e) after peeling
// parentheses that wrap exactly that term. A "(" left open at the end of the
// text is peeled as well: "1) AND (1=1" is closed by the injected query.
func (t *textScan) connectors(a, e, lo, hi int) (left, right int) {
	l, s := t.l, t.sql
	left, right = a-1, e
	for left >= lo && l.punct(s, left, '(') && (right >= hi || l.punct(s, right, ')')) && t.groupParen(left, lo) {
		left--
		right = min(right+1, hi)
	}
	return left, right
}

// groupParen reports whether the "(" at token i only groups an expression:
// it is not a function call or the list of IN (...).
func (t *textScan) groupParen(i, lo int) bool {
	if i <= lo {
		return true
	}
	p := t.l.toks[i-1]
	switch p.kind {
	case tkPunct:
		c := t.sql[p.start]
		return c == '(' || c == ',' || c == ';'
	case tkWord:
		return predicateOpener(p.kw)
	}
	return false
}

// isOrConnector reports whether token i is OR, or, when pipes is set, MySQL's
// || (logical OR there, concatenation elsewhere).
func (t *textScan) isOrConnector(i, lo, hi int, pipes bool) bool {
	if i < lo || i >= hi {
		return false
	}
	tk := t.l.toks[i]
	return tk.kind == tkWord && tk.kw == kwOr || pipes && tk.kind == tkOp && t.sql[tk.start:tk.end] == "||"
}

// tautologySeverity classifies the constant-true term [a, res.end).
//   - OR-connected: it makes the whole condition true (CRITICAL).
//   - It is the entire WHERE or HAVING condition: CRITICAL, or MEDIUM on a
//     SELECT.
//   - AND-ed after another term, or leading an AND group that follows an OR:
//     the probe of a boolean-based blind injection, or a login bypass such as
//     "name = ” OR 'a'='a' AND ..." (MEDIUM).
//   - Leading a condition or a parenthesised group, as in "WHERE 1=1 AND x",
//     an ON condition or an assignment: the query-builder idiom (none).
//
// value is set where the text computes a value instead of a condition (a select
// list): an AND operand there filters nothing and is not reported.
func (t *textScan) tautologySeverity(a, lo, hi int, res termResult, value bool) (sev Severity, and, flag bool) {
	left, right := t.connectors(a, res.end, lo, hi)
	if res.bare {
		// A lone TRUE or number is only a condition next to a connector;
		// parentheses around it may be a list or call.
		left, right = a-1, res.end
	}
	if left >= lo && (t.l.word(left, kwNot) || t.l.op(t.sql, left, "!")) {
		return "", false, false
	}
	// AND binds tighter than OR: in "a OR 1=1 AND b" the constant belongs to
	// the AND group, which is only as true as b.
	leftAnd := left >= lo && t.isAnd(left, hi)
	rightAnd := t.isAnd(right, hi)
	leftOr := t.isOrConnector(left, lo, hi, res.plain)
	if leftOr && !rightAnd || t.isOrConnector(right, lo, hi, res.plain) && !leftAnd {
		return SeverityCritical, false, true
	}
	if leftAnd || leftOr {
		return SeverityMedium, true, !value
	}
	if res.bare {
		return "", false, false
	}
	// A SELECT whose whole filter is constant-true is only MEDIUM; the same
	// filter on UPDATE or DELETE hits every row and stays CRITICAL. A numeric
	// "WHERE 1=1" on a SELECT is the ORM query-builder idiom and is not a
	// finding at all (as a leading AND conjunct it never reaches here).
	sev = SeverityCritical
	if t.selectOnly(lo) {
		if t.l.word(left, kwWhere) && t.oneEqualsOne(res.inLo, res.inHi) {
			return "", false, false
		}
		sev = SeverityMedium
	}
	if left >= lo && (t.l.word(left, kwWhere) || t.l.word(left, kwHaving) || t.l.word(left, kwQualify) || t.l.word(left, kwPrewhere)) && (right >= hi || !rightAnd && !t.l.word(right, kwOr)) {
		return sev, false, true
	}
	return "", false, false
}

// oneEqualsOne reports whether the tokens [a, e) are exactly "1 = 1".
func (t *textScan) oneEqualsOne(a, e int) bool {
	l, s := t.l, t.sql
	return e == a+3 && l.toks[a].kind == tkNum && s[l.toks[a].start:l.toks[a].end] == "1" &&
		l.op(s, a+1, "=") && l.toks[a+2].kind == tkNum && s[l.toks[a+2].start:l.toks[a+2].end] == "1"
}

// selectOnly reports whether the statement starting at token lo only reads
// data: it begins with SELECT, or with WITH and contains no DML keyword.
func (t *textScan) selectOnly(lo int) bool {
	if lo >= len(t.l.toks) {
		return false
	}
	switch t.l.toks[lo].kw {
	case kwSelect:
		return true
	case kwWith:
		return t.l.kwSeen&(1<<kwDelete|1<<kwUpdate|1<<kwInsert) == 0
	}
	return false
}

// mayStartConstant is a cheap test of token i and the next one: it is false
// only when constChainAt finds nothing at i.
func (t *textScan) mayStartConstant(i, hi int) bool {
	l := t.l
	tk := &l.toks[i]
	switch tk.kind {
	case tkNum, tkStr, tkQIdent, tkOp:
		return true
	case tkPunct:
		return t.sql[tk.start] == '('
	case tkWord:
		switch tk.kw {
		case kwNot, kwTrue, kwFalse, kwNull:
			return true
		case kwNone:
		default:
			if !identLikeKeyword(tk.kw) {
				return false
			}
		}
		// A name is only constant in "name op name" and "t.name op t.name".
		if i+1 >= hi {
			return false
		}
		n := &l.toks[i+1]
		return n.kind == tkOp || n.kind == tkPunct && t.sql[n.start] == '.'
	}
	return false
}

// afterFilterOrAnd reports whether the token before i may leave
// termContext.filterOrAnd set.
func (t *textScan) afterFilterOrAnd(i, lo int) bool {
	if i <= lo {
		return false
	}
	p := &t.l.toks[i-1]
	switch p.kind {
	case tkWord:
		switch p.kw {
		case kwAnd, kwNot, kwWhere, kwHaving, kwQualify, kwPrewhere:
			return true
		}
	case tkPunct:
		return t.sql[p.start] == '('
	case tkOp:
		return true
	}
	return false
}

// findTautologies reports a constant-true predicate in statement tokens
// [lo, hi): the first CRITICAL one, else the first of any severity.
func (t *textScan) findTautologies(lo, hi int) {
	l := t.l
	// Without an OR (or a "||" that MySQL reads as OR) only a whole filter
	// condition or an AND operand can be reported, so other term starts are
	// skipped cheaply.
	orFree := l.kwSeen&(1<<kwOr) == 0 && !t.hasPipesOr
	if orFree && l.kwSeen&(1<<kwAnd|1<<kwWhere|1<<kwHaving|1<<kwQualify|1<<kwPrewhere) == 0 && !strings.Contains(t.sql, "&&") {
		return
	}
	var assign []bool
	assignReady := false
	var best termResult
	var bestSev Severity
	bestAnd := false
	ctx := &l.termCtx
	*ctx = termContext{stack: ctx.stack[:0]}
	next := lo // tokens before next belong to a term already examined
	seen := lo // ctx has advanced over the tokens before seen
	for i := lo; i < hi; i++ {
		if i > lo {
			// No term starts after a name or a literal: most tokens stop here.
			if p := &l.toks[i-1]; p.kind == tkNum || p.kind == tkStr || p.kind == tkWord && p.kw == kwNone {
				continue
			}
		}
		if i < next || orFree && !t.afterFilterOrAnd(i, lo) || !t.mayStartConstant(i, hi) || !t.termStartOK(i, lo) {
			continue
		}
		if i > lo && (l.word(i-1, kwNot) || l.op(t.sql, i-1, "!")) {
			continue // folded, or refused, together with its negation
		}
		res, ok := t.constChainAt(i, hi, 0, false)
		if !ok || !res.value {
			continue
		}
		// Constants are rare, so the context is only brought up to date here.
		for ; seen < i; seen++ {
			ctx.step(t, seen)
		}
		if ctx.betweenAnd || orFree && !ctx.filterOrAnd {
			continue
		}
		if !assignReady {
			assign, assignReady = t.setContext(lo, hi), true
		}
		if assign != nil && assign[i-lo] {
			continue
		}
		next = res.end
		sev, and, flag := t.tautologySeverity(i, lo, hi, res, ctx.top.value)
		if !flag || bestSev != "" && sev != SeverityCritical {
			continue
		}
		best, bestSev, bestAnd = res, sev, and
		if sev == SeverityCritical {
			break
		}
	}
	// One finding of each kind is reported per text; its strings are only
	// built when it is new.
	key := "taut" // CRITICAL
	switch {
	case bestSev == "":
		return
	case bestAnd:
		key = "tautand"
	case bestSev == SeverityMedium:
		key = "tautwhole"
	}
	if slices.Contains(t.sink.keys, key) {
		return
	}
	at := l.toks[best.inLo].start
	snippet := excerpt(t.sql[at:l.toks[best.inHi-1].end])
	desc := "Always-true condition detected (tautology): " + snippet
	risk := "Authentication bypass via always-true condition"
	if bestAnd {
		desc = "Always-true AND condition detected (tautology): " + snippet
		risk = andTautologyRisk
	}
	t.sink.add(int(at), bestSev, PatternTautology, key, desc, risk, tautologySuggestion)
}

// Texts shared by the text and AST scans.
const (
	andTautologyRisk    = "Boolean-based blind injection probe, or a bypass of the conditions before it"
	tautologySuggestion = "Use parameterized queries to prevent tautology injection"
)

// excerpt returns the start of s for a finding. Findings go to reports and CI
// logs, so it hides credentials.
func excerpt(s string) string {
	s = clip(s, 60)
	return credmask.Mask(s, 0, len(s))
}

// clip shortens s to at most n bytes on a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// appendLowerASCIIOrFold appends strings.ToLower(w) to buf, allocating only
// for non-ASCII text.
func appendLowerASCIIOrFold(buf []byte, w string) []byte {
	for i := 0; i < len(w); i++ {
		if w[i] >= 0x80 {
			return append(buf, strings.ToLower(w)...)
		}
	}
	for i := 0; i < len(w); i++ {
		c := w[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf = append(buf, c)
	}
	return buf
}
