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

import "strings"

// The token analysis (analyzeText) can only report a finding when the text
// holds one of a few literals. needsTextAnalysis decides from the literals the
// prefilter matcher already found, plus short byte checks, whether it can be
// skipped. Every condition is necessary for some finding under every lexical
// interpretation, because it looks at the raw bytes whether or not they end
// up inside a string or comment:
//
//   - stacked statements need a SQL*Plus "/" on its own line or a ";"
//     followed by a word that can begin a reportable statement
//     (stackedMayMatch);
//   - comment findings need "--", "/*" or "#";
//   - UNION findings need "union";
//   - an OR-connected tautology needs the word OR or "||";
//   - without OR, a tautology must be a whole WHERE, HAVING, QUALIFY or
//     PREWHERE condition or follow an AND or "&&", and its first operand is a
//     literal or equals the other (orOrConstantFilter);
//   - dangerous function and table-function findings need a call of a listed
//     name (callMayBeListed).
//
// A backslash changes how strings end, so it also runs the analysis.
var (
	gateAlways = compiledPattern{cnf: [][]string{{"--", "/*", "#", "\\", "union", "||", "&&"}}}
	gateSemi   = compiledPattern{cnf: [][]string{{";"}}}
	// gateSelect: a stacked SELECT is only reported for these words.
	gateSelect = compiledPattern{cnf: [][]string{{"system$", "outfile", "dumpfile"}}}
	gateOr     = compiledPattern{cnf: [][]string{{"or"}}}
	gateFilter = compiledPattern{cnf: [][]string{{"where", "having", "qualify", "prewhere"}}}
	gateAnd    = compiledPattern{cnf: [][]string{{"and"}}}
	gateSlash  = compiledPattern{cnf: [][]string{{"/"}}}
	gateParen  = compiledPattern{cnf: [][]string{{"("}}}
)

// gatePatterns are the gate literals added to the prefilter matcher.
func gatePatterns() []*compiledPattern {
	return []*compiledPattern{&gateAlways, &gateSemi, &gateSelect, &gateOr, &gateFilter, &gateAnd, &gateSlash, &gateParen}
}

// callNames holds every function name findFunctions reacts to.
var callNames = func() map[string]bool {
	m := make(map[string]bool, len(funcRules)+len(blindOuter)+len(tableFuncNames))
	for k := range funcRules {
		m[k] = true
	}
	for k := range blindOuter {
		m[k] = true
	}
	for k := range tableFuncNames {
		m[k] = true
	}
	return m
}()

// needsTextAnalysis reports whether analyzeText can report anything for sql,
// given the literals present in it and where its filter words end. false is only returned when no finding is
// possible.
func needsTextAnalysis(sql string, present litSet, words *wordEnds) bool {
	if gateAlways.filter.pass(present) {
		return true
	}
	if gateSemi.filter.pass(present) && stackedMayMatch(sql, gateSelect.filter.pass(present)) {
		return true
	}
	if gateSlash.filter.pass(present) && strings.ContainsAny(sql, "\r\n") {
		return true
	}
	if words.n > 0 && orOrConstantFilter(sql, words) {
		return true
	}
	if gateParen.filter.pass(present) && callMayBeListed(sql) {
		return true
	}
	return false
}

// mayStartWord reports whether the lexer can begin a word at sql[i]: the
// byte before it is not a letter, '_' or non-ASCII byte that would extend an
// earlier word. A digit, '$' or '#' before it is treated as a possible
// boundary, because the lexer reads "$OR" as the operator "$" and the keyword
// OR; that only makes a match more likely.
func mayStartWord(sql string, i int) bool {
	return i == 0 || !wordStart(sql[i-1])
}

// gateWords returns the literals orOrConstantFilter wants the positions of.
func gateWords() (ids litSet) {
	for _, p := range []*compiledPattern{&gateOr, &gateFilter, &gateAnd} {
		ids[0] |= p.filter.all[0]
		ids[1] |= p.filter.all[1]
		for _, m := range p.filter.anyOf {
			ids[0] |= m[0]
			ids[1] |= m[1]
		}
	}
	return ids
}

// filterInitial maps the first letter of WHERE, HAVING, QUALIFY, PREWHERE,
// AND and OR, in either case, to the lower-case second one, and other bytes to 0.
var filterInitial = func() (t [256]byte) {
	for _, kw := range [...]string{"where", "having", "qualify", "prewhere", "and", "or"} {
		t[kw[0]], t[kw[0]-('a'-'A')] = kw[1], kw[1]
	}
	return t
}()

func isSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

func asciiLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

// orOrConstantFilter reports whether sql has the word OR, or a WHERE, HAVING,
// QUALIFY, PREWHERE or AND followed by a condition that may be a constant
// comparison: its first operand is not a plain column name, or it compares a
// column with itself. Without an OR these are the only tautologies the analysis
// reports. words holds where the first of these letter sequences end; only a
// text with more of them than it can hold is searched further.
func orOrConstantFilter(sql string, words *wordEnds) bool {
	from := 0
	for _, e := range words.end[:words.n] {
		from = int(e)
		n := 5 // WHERE, or the end of PREWHERE
		switch sql[from-1] | 0x20 {
		case 'r':
			n = 2 // OR
		case 'd':
			n = 3 // AND
		case 'g':
			n = 6 // HAVING
		case 'y':
			n = 7 // QUALIFY
		default:
			if from >= 8 && equalFoldLower(sql[from-8:from], "prewhere") {
				n = 8
			}
		}
		if filterWordMatters(sql, from-n, n) {
			return true
		}
	}
	if words.n < len(words.end) {
		return false
	}
	var second byte // the letter that makes sql[i-1:i+1] begin a word, or 0
	for i := from; i < len(sql); i++ {
		// One comparison of two letters: "a" alone is too common for a branch
		// on the first letter to be predictable. No byte|0x20 is 0.
		b := sql[i]
		hit := b|0x20 == second
		second = filterInitial[b]
		if !hit {
			continue
		}
		for _, kw := range [...]string{"and", "or", "where", "having", "qualify", "prewhere"} {
			if at, n := i-1, len(kw); at+n <= len(sql) && equalFoldLower(sql[at:at+n], kw) {
				if filterWordMatters(sql, at, n) {
					return true
				}
				break
			}
		}
	}
	return false
}

// filterWordMatters reports whether the n letters at sql[i], which spell one of
// the words of orOrConstantFilter, are a whole word that makes it true.
func filterWordMatters(sql string, i, n int) bool {
	if !mayStartWord(sql, i) || i+n < len(sql) && wordPart(sql[i+n]) {
		return false
	}
	return n == len("or") || conditionMayBeConstant(sql, i+n) && (n != len("and") || !andOfConstantBetween(sql, i))
}

// andOfConstantBetween reports whether the AND at sql[i] is certainly the one of
// "BETWEEN 1 AND", "BETWEEN 1 PRECEDING AND" or "BETWEEN '2024-01-31' AND".
// Only spaces, digits, those words and one quoted run of digits, spaces and
// "-:./" lie between, so the AND is either the one of BETWEEN or inside a
// string under every lexical interpretation.
func andOfConstantBetween(sql string, i int) bool {
	sawValue := false
	for j := i; ; {
		end := j
		for end > 0 && isSpaceByte(sql[end-1]) {
			end--
		}
		start := end
		quoted := !sawValue && end > 0 && sql[end-1] == '\''
		if quoted {
			start--
			for start > 0 && (digit(sql[start-1]) || strings.IndexByte(" -:./", sql[start-1]) >= 0) {
				start--
			}
			if start == 0 || sql[start-1] != '\'' {
				return false
			}
			start--
		} else {
			for start > 0 && wordPart(sql[start-1]) {
				start--
			}
		}
		w := sql[start:end]
		switch {
		case end == j || w == "" || start == 0 || !isSpaceByte(sql[start-1]):
			return false
		case quoted:
			sawValue = true
		case !sawValue && equalFoldLower(w, "preceding"):
		case !sawValue && strings.Trim(w, "0123456789") == "":
			sawValue = true
		default:
			return sawValue && equalFoldLower(w, "between")
		}
		j = start
	}
}

// conditionMayBeConstant inspects the condition that starts at sql[j:]. It
// returns false only when the condition begins "column op other", where
// column is an unquoted name or path and other cannot be the same column, or
// when no comparison follows the column.
func conditionMayBeConstant(sql string, j int) bool {
	for j < len(sql) {
		if isSpaceByte(sql[j]) || sql[j] == '(' {
			j++
			continue
		}
		if sql[j]|0x20 == 'n' && j+3 <= len(sql) && equalFoldLower(sql[j:j+3], "not") && (j+3 == len(sql) || !wordPart(sql[j+3])) {
			j += 3
			continue
		}
		break
	}
	if j >= len(sql) {
		return false
	}
	if c := sql[j]; c == '?' || c == ':' || c == '$' && j+1 < len(sql) && digit(sql[j+1]) {
		return false // a bind parameter is not a constant operand
	}
	if sql[j] == '`' || sql[j] == '[' {
		return quotedNameMayBeConstant(sql, j)
	}
	a, j, ok := plainPath(sql, j)
	if !ok {
		return true // a literal, parameter, quoted name or non-ASCII text
	}
	if n := len(a); (n == 4 || n == 5) && (equalFoldLower(a, "true") || equalFoldLower(a, "false") || equalFoldLower(a, "null")) {
		return true
	}
	if j < len(sql) && sql[j] == '(' {
		return false // a function call is not a constant operand
	}
	for j < len(sql) && isSpaceByte(sql[j]) {
		j++
	}
	if j < len(sql) && sql[j] == '.' {
		return true // a path written with spaces ("t . c")
	}
	op := j
	for j < len(sql) && (sql[j] == '=' || sql[j] == '<' || sql[j] == '>' || sql[j] == '!') {
		j++
	}
	if j == op {
		// IS, LIKE, BETWEEN and IN are only constant-true for a literal operand.
		return false
	}
	for j < len(sql) && isSpaceByte(sql[j]) {
		j++
	}
	if j >= len(sql) {
		return false
	}
	switch c := sql[j]; {
	case c == '"' || c == '`' || c == '[' || c >= 0x80:
		return true // a quoted or non-ASCII name may equal a
	case !asciiLetter(c):
		return false // a literal, parameter or expression never equals a column
	}
	b, j, ok := plainPath(sql, j)
	if !ok || equalFoldPath(a, b) {
		return true
	}
	for j < len(sql) && isSpaceByte(sql[j]) {
		j++
	}
	return j < len(sql) && sql[j] == '.'
}

// quotedNameMayBeConstant is conditionMayBeConstant for a condition that starts
// with a `name` or [name]. It returns false only for "name op literal" and
// "name op parameter", written with a simple ASCII name or dotted path.
func quotedNameMayBeConstant(sql string, j int) bool {
	for {
		if j >= len(sql) {
			return true
		}
		q := sql[j]
		switch q {
		case '[':
			q = ']'
		case '`':
		default:
			return true
		}
		for j++; j < len(sql) && wordPart(sql[j]) && sql[j] < 0x80; j++ {
		}
		if j >= len(sql) || sql[j] != q {
			return true
		}
		j++
		if j < len(sql) && sql[j] == '.' {
			j++
			continue
		}
		break
	}
	for j < len(sql) && isSpaceByte(sql[j]) {
		j++
	}
	op := j
	for j < len(sql) && (sql[j] == '=' || sql[j] == '<' || sql[j] == '>' || sql[j] == '!') {
		j++
	}
	if j == op {
		// As for a plain name; an operator such as "->" is not a comparison.
		return j >= len(sql) || !asciiLetter(sql[j])
	}
	for j < len(sql) && isSpaceByte(sql[j]) {
		j++
	}
	if j >= len(sql) {
		return true
	}
	c := sql[j]
	if (c == 'N' || c == 'n') && j+1 < len(sql) && sql[j+1] == '\'' {
		return false
	}
	return !digit(c) && c != '?' && c != ':' && c != '@' && c != '\''
}

// pathByte marks the ASCII bytes of a dotted path: word bytes and ".".
var pathByte = func() (t [256]bool) {
	for c := range 0x80 {
		t[c] = wordPart(byte(c)) || c == '.'
	}
	return t
}()

// plainPath reads an unquoted ASCII name or dotted path at sql[j:]. ok is
// false when sql[j] does not start a name, or when the path continues with a
// quote or a non-ASCII byte.
func plainPath(sql string, j int) (string, int, bool) {
	start := j
	if j >= len(sql) || !asciiLetter(sql[j]) {
		return "", j, false
	}
	for j < len(sql) && pathByte[sql[j]] {
		j++
	}
	if j < len(sql) {
		if c := sql[j]; c >= 0x80 || c == '"' || c == '`' || c == '[' || c == '\'' {
			return "", j, false
		}
	}
	return sql[start:j], j, true
}

// equalFoldPath compares two ASCII names ignoring case.
func equalFoldPath(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if y >= 'A' && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// callMayBeListed reports whether a "(" in sql may follow a name that
// findFunctions reacts to. The name is the run of word bytes before the "("
// or any suffix of it that the lexer may read as a word of its own ("$url(").
func callMayBeListed(sql string) bool {
	for i := 0; ; {
		k := strings.IndexByte(sql[i:], '(')
		if k < 0 {
			return false
		}
		k += i
		end := k
		for end > 0 && isSpaceByte(sql[end-1]) {
			end--
		}
		for p := end - 1; p >= 0 && wordPart(sql[p]); p-- {
			if !wordStart(sql[p]) || !mayStartWord(sql, p) {
				continue
			}
			if ok, _ := lookupFold(callNames, sql[p:end]); ok {
				return true
			}
		}
		i = k + 1
	}
}

// stackedStarters holds every word that can begin a statement findStacked
// reports (stackedCritical), or that changes where the next statement begins
// (DELIMITER). SELECT is handled by stackedMayMatch.
var stackedStarters = func() map[string]bool {
	m := make(map[string]bool, len(criticalVerbs)+6)
	for k := range criticalVerbs {
		m[k] = true
	}
	for _, k := range [...]string{"create", "set", "begin", "declare", "with", "delimiter"} {
		m[k] = true
	}
	return m
}()

// stackedMayMatch reports whether some ";" in sql may be followed by a
// statement that findStacked reports. The gate only calls it when sql has no
// comment and no backslash (gateAlways runs the analysis otherwise), so under
// every lexing the token after a ";" token starts at the next non-space byte.
// It returns false only when each ";" is followed by the end of the text, a
// byte that cannot begin a word token, or an ASCII word that cannot begin a
// reported statement. A stacked SELECT is reported only for a system$ call or
// INTO OUTFILE/DUMPFILE, so it counts only when selectRisk is set: the text
// spells one of those words (the literal matcher also folds U+017F and U+212A,
// which only widens the check).
func stackedMayMatch(sql string, selectRisk bool) bool {
	for i := 0; ; {
		k := strings.IndexByte(sql[i:], ';')
		if k < 0 {
			return false
		}
		j := i + k + 1
		for j < len(sql) && isSpaceByte(sql[j]) {
			j++
		}
		if j >= len(sql) {
			return false
		}
		i = j
		switch c := sql[j]; {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_':
			e, hi := j+1, byte(0)
			for e < len(sql) && wordPart(sql[e]) {
				hi |= sql[e]
				e++
			}
			w := sql[j:e]
			i = e
			if hi >= 0x80 {
				return true // non-ASCII: may fold to a starter
			}
			if equalFoldLower(w, "select") {
				if selectRisk {
					return true
				}
				continue
			}
			if ok, _ := lookupFold(stackedStarters, w); ok {
				return true
			}
		case digit(c) || strings.IndexByte("();,=<>+*%.'", c) >= 0:
			// Not a word token.
		default:
			return true // a quoted name, variable, sigil or non-ASCII byte
		}
	}
}
