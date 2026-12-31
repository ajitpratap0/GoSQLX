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
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// findingSink collects text findings, keeping the first one per key so a
// statement analyzed under several lexical interpretations reports each
// problem once.
type findingSink struct {
	sql      string
	findings []Finding
	keys     []string
}

var sinkPool = sync.Pool{New: func() any { return &findingSink{} }}

func getSink(sql string) *findingSink {
	k, ok := sinkPool.Get().(*findingSink)
	if !ok {
		k = &findingSink{}
	}
	k.sql = sql
	k.findings = k.findings[:0]
	k.keys = k.keys[:0]
	return k
}

func putSink(k *findingSink) {
	k.sql = ""
	for i := range k.findings {
		k.findings[i] = Finding{}
	}
	sinkPool.Put(k)
}

// lineCol converts a byte offset in sql to a 1-based line and column. Columns
// count runes.
func lineCol(sql string, offset int) (line, col int) {
	if offset > len(sql) {
		offset = len(sql)
	}
	line, lineStart := 1, 0
	for i := 0; i < offset; i++ {
		if sql[i] == '\n' {
			line++
			lineStart = i + 1
		}
	}
	return line, utf8.RuneCountInString(sql[lineStart:offset]) + 1
}

func (k *findingSink) add(offset int, sev Severity, pat PatternType, key, desc, risk, sugg string) {
	if slices.Contains(k.keys, key) {
		return
	}
	k.keys = append(k.keys, key)
	line, col := lineCol(k.sql, offset)
	k.findings = append(k.findings, Finding{
		Severity: sev, Pattern: pat, Description: desc, Risk: risk, Suggestion: sugg,
		Line: line, Column: col,
	})
}

// textScan analyzes one lexical interpretation of one text.
type textScan struct {
	sql        string
	l          *lexed
	sink       *findingSink
	frag       bool // the text was lexed from inside an injected string
	raw        bool // the text still holds its comments
	hasPipesOr bool
	bodyScan   bool // anonymous blocks after a plain query are scanned for DML
}

// analyzeText lexes the views under the interpretations that can expose
// executable code and runs every token-based check on each. views[0] is the
// raw text; the others have comments removed (same length, comments blanked).
//
// Each extra interpretation runs only when the text holds what makes it differ
// from the default lexing: a backslash, a '#', a "--" followed by a non-space
// byte, or a quote that could open a string. A one-line query without them is
// lexed once.
func analyzeText(sql string, views []string, sink *findingSink, skipSame bool) {
	hasBackslash := strings.IndexByte(sql, '\\') >= 0
	hasHash := strings.IndexByte(sql, '#') >= 0
	hasDashDash := mysqlDashDiffers(sql)
	hasQuote := strings.IndexByte(sql, '\'') >= 0 || strings.IndexByte(sql, '"') >= 0
	// With skipSame, a comment-blanked view whose tokens equal those of the raw
	// text under the default interpretation is skipped: it adds nothing
	// (sameTokensAsView). Only that single interpretation runs on the views
	// when the text has no backslash.
	var redundant uint64
	for vi, view := range views {
		if vi > 0 && vi <= 64 && redundant&(1<<(vi-1)) != 0 {
			continue
		}
		// Interpretations that differ in how strings end. Input spliced into an
		// application's literal ("x' OR 1=1 --") is left inside a string by every
		// one of them; only then is it analyzed as starting inside the string.
		var open [2]byte
		allOpen := true
		for mode, bs := range [2]bool{false, true} {
			if bs && !hasBackslash {
				continue
			}
			if skipSame && vi == 0 && mode == 0 && !hasBackslash && len(views) > 1 {
				open[mode], redundant = analyzeLexingViews(view, lexOpts{}, true, false, sink, views[1:])
			} else {
				open[mode] = analyzeLexing(view, lexOpts{backslash: bs}, vi == 0, false, sink)
			}
			if open[mode] == 0 {
				allOpen = false
			}
			if vi == 0 && hasHash {
				analyzeLexing(view, lexOpts{backslash: bs, hash: true}, true, false, sink)
			}
			if vi == 0 && hasDashDash {
				analyzeLexing(view, lexOpts{backslash: bs, mysqlDash: true}, true, false, sink)
			}
		}
		if !allOpen && vi == 0 && hasQuote {
			// Quotes that balance by count can still be misaligned: the text
			// "' OR '1'='1" has four. A text that does not begin like a statement
			// is a fragment of one.
			if q := fragmentQuote(view); q != 0 {
				open = [2]byte{q, 0}
				if hasBackslash {
					open[1] = q
				}
				allOpen = true
			}
		}
		if allOpen {
			for mode, q := range open {
				if q != 0 {
					analyzeLexing(view, lexOpts{backslash: mode == 1, startQuote: q}, vi == 0, true, sink)
				}
			}
		}
	}
}

// mysqlDashDiffers reports whether MySQL's "--" rule (a comment only when
// whitespace or the end follows) can lex s differently from the standard rule:
// some "--" is followed by a byte other than whitespace.
func mysqlDashDiffers(s string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], "--")
		if j < 0 {
			return false
		}
		i += j
		if i+2 < len(s) && s[i+2] > ' ' {
			return true
		}
		i += 2
	}
}

// fragmentQuote returns the quote byte that opens a string in a text that does
// not begin like a statement, or 0. Such a text is input meant to be spliced
// into a statement, so a quote in it closes the application's literal. Only a
// quote that starts a string token counts: an apostrophe in a comment does not.
func fragmentQuote(view string) byte {
	// A text that opens with a statement keyword is not a fragment. Deciding
	// that from the first word avoids lexing the whole text again.
	if w := leadingWord(view); w != "" {
		if ok, _ := lookupFold(startVerbs, w); ok || statementVerb(w) {
			return 0
		}
	}
	l := getLexed()
	defer putLexed(l)
	lexSQL(view, lexOpts{}, l)
	if len(l.toks) == 0 {
		return 0
	}
	first := l.toks[0]
	if first.kind == tkPunct && view[first.start] == '(' {
		return 0
	}
	if first.kind == tkWord && (first.kw == kwSelect || startVerbs[strings.ToLower(view[first.start:first.end])] || statementVerb(view[first.start:first.end])) {
		return 0
	}
	for _, tk := range l.toks {
		if tk.kind == tkStr && (view[tk.start] == '\'' || view[tk.start] == '"') {
			return view[tk.start]
		}
	}
	return 0
}

// leadingWord returns the first word of s after whitespace and comments, or ""
// when s does not start with a plain word.
func leadingWord(s string) string {
	i := 0
	for i < len(s) {
		switch {
		case s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r':
			i++
		case strings.HasPrefix(s[i:], "--"):
			n := strings.IndexByte(s[i:], '\n')
			if n < 0 {
				return ""
			}
			i += n + 1
		case strings.HasPrefix(s[i:], "/*"):
			n := strings.Index(s[i+2:], "*/")
			if n < 0 {
				return ""
			}
			i += n + 4
		default:
			j := i
			for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z') {
				j++
			}
			if j < len(s) && wordPart(s[j]) {
				return "" // a longer identifier; leave it to the lexer
			}
			return s[i:j]
		}
	}
	return ""
}

var startVerbs = map[string]bool{
	"begin": true, "declare": true, "explain": true, "if": true, "while": true,
	"replace": true, "vacuum": true, "analyze": true, "pragma": true, "attach": true,
	"load": true, "do": true, "prepare": true, "deallocate": true, "lock": true,
	"describe": true, "desc": true, "rename": true, "comment": true, "commit": true,
	"rollback": true, "savepoint": true, "release": true, "start": true, "end": true,
	"unload": true, "export": true, "system": true, "detach": true, "reindex": true,
	"refresh": true, "cluster": true, "checkpoint": true, "listen": true, "notify": true,
	"discard": true, "reset": true, "import": true, "put": true, "get": true, "list": true,
	"remove": true, "undrop": true, "optimize": true, "kill": true, "flush": true,
	"handler": true, "stop": true, "delete": true, "waitfor": true, "print": true,
	"return": true, "throw": true, "raiserror": true, "go": true,
}

// analyzeLexing lexes view under o, runs every token-based check and returns
// the quote byte of a string left open at the end, or 0.
func analyzeLexing(view string, o lexOpts, raw, frag bool, sink *findingSink) byte {
	open, _ := analyzeLexingViews(view, o, raw, frag, sink, nil)
	return open
}

// analyzeLexingViews is analyzeLexing that also reports, for each of others
// (up to 64), whether lexing it under o yields exactly the tokens of view
// (sameTokensAsView). Such a view needs no analysis of its own.
func analyzeLexingViews(view string, o lexOpts, raw, frag bool, sink *findingSink, others []string) (byte, uint64) {
	l := getLexed()
	defer putLexed(l)
	lexSQL(view, o, l)
	t := textScan{sql: view, l: l, sink: sink, raw: raw, frag: frag, hasPipesOr: strings.Contains(view, "||")}
	t.run()
	var same uint64
	if l.unterminated == 0 {
		for i, other := range others {
			if i < 64 && sameTokensAsView(view, other, l.comments) {
				same |= 1 << i
			}
		}
	}
	return l.unterminated, same
}

// sameTokensAsView reports whether other, a comment-blanked view of the same
// length as view, lexes to the tokens of view: outside the comments the lexer
// found in view the two texts are equal, and each such comment is either kept
// verbatim or blanked whole (spaces, line breaks kept). The lexer only looks
// past a token's end for a "]" ([name] identifiers), so a text with "[" is
// never treated as equal. Findings of other would then repeat those of view,
// except comment findings, which only the raw view reports.
func sameTokensAsView(view, other string, comments []comment) bool {
	if len(view) != len(other) || strings.IndexByte(view, '[') >= 0 {
		return false
	}
	at := 0
	for _, c := range comments {
		if view[at:c.start] != other[at:c.start] {
			return false
		}
		if seg := other[c.start:c.end]; seg != view[c.start:c.end] {
			for k := 0; k < len(seg); k++ {
				if seg[k] != ' ' && (seg[k] != view[c.start+k] || seg[k] != '\n' && seg[k] != '\r') {
					return false
				}
			}
		}
		at = c.end
	}
	return view[at:] == other[at:]
}

func (t *textScan) run() {
	ranges := t.splitStatements()
	for _, r := range ranges {
		if r.lo >= r.hi {
			continue
		}
		t.findTautologies(r.lo, r.hi)
		t.findUnions(r.lo, r.hi)
	}
	t.findFunctions()
	t.findStacked(ranges)
	if t.raw {
		t.findComments(ranges)
	}
}

// stmtRange is a statement's half-open token range.
type stmtRange struct{ lo, hi int }

// splitStatements splits the tokens at top-level semicolons. Semicolons inside
// parentheses, BEGIN..END blocks (triggers, procedures, anonymous blocks),
// CASE..END and Oracle declaration sections do not end a statement. When the
// blocks do not balance, plain semicolon splitting is used so that an
// unbalanced fragment cannot hide the statements after it.
func (t *textScan) splitStatements() []stmtRange {
	if out, ok := t.splitBlocks(true); ok {
		return out
	}
	out, _ := t.splitBlocks(false)
	return out
}

// beginIsBlock reports whether the BEGIN at token i opens a block rather than
// a transaction.
func (t *textScan) beginIsBlock(i int) bool {
	l := t.l
	if i+1 >= len(l.toks) {
		return false
	}
	n := l.toks[i+1]
	if n.kind == tkPunct && t.sql[n.start] == ';' {
		return false
	}
	if n.kind == tkWord {
		switch n.kw {
		case kwTransaction, kwTran, kwWork:
			return false
		}
		if ok, _ := lookupFold(txnWords, t.sql[n.start:n.end]); ok {
			return false
		}
	}
	return true
}

var txnWords = map[string]bool{
	"deferred": true, "immediate": true, "exclusive": true, "isolation": true,
	"read": true, "distributed": true, "start": true,
}

// declareStartsBlock reports whether the DECLARE at token i begins an
// Oracle/Snowflake/PostgreSQL declaration section followed by BEGIN, rather
// than a stand-alone variable declaration.
func (t *textScan) declareStartsBlock(i int) bool {
	l := t.l
	if i+1 < len(l.toks) && l.toks[i+1].kind == tkWord && t.sql[l.toks[i+1].start] == '@' {
		return false
	}
	segStart := true
	for j := i + 1; j < len(l.toks); j++ {
		tk := l.toks[j]
		if tk.kind == tkPunct && t.sql[tk.start] == ';' {
			segStart = true
			continue
		}
		if !segStart {
			if tk.kind == tkWord && tk.kw == kwBegin && l.punct(t.sql, j-1, ';') {
				return true
			}
			continue
		}
		segStart = false
		if tk.kind != tkWord {
			return false
		}
		switch tk.kw {
		case kwBegin:
			return true
		case kwDeclare, kwNone:
			// declaration; fall through to the next segment
		default:
			return false
		}
		if tk.kw == kwNone && statementVerb(t.sql[tk.start:tk.end]) {
			return false
		}
	}
	return false
}

var verbWords = map[string]bool{
	"select": true, "insert": true, "update": true, "delete": true, "drop": true,
	"create": true, "alter": true, "set": true, "call": true, "exec": true,
	"execute": true, "with": true, "merge": true, "grant": true, "revoke": true,
	"truncate": true, "use": true, "show": true, "copy": true, "values": true,
}

func statementVerb(w string) bool {
	ok, _ := lookupFold(verbWords, w)
	return ok
}

// aloneOnLine reports whether token i has only whitespace before it and after
// it on its line.
func (t *textScan) aloneOnLine(i int) bool {
	l, s := t.l, t.sql
	tk := l.toks[i]
	before := 0
	if i > 0 {
		before = int(l.toks[i-1].end)
	}
	if i > 0 && !strings.ContainsAny(s[before:tk.start], "\r\n") {
		return false
	}
	if i+1 < len(l.toks) {
		return strings.ContainsAny(s[tk.end:l.toks[i+1].start], "\r\n")
	}
	return true
}

func (t *textScan) splitBlocks(useBlocks bool) ([]stmtRange, bool) {
	l, s := t.l, t.sql
	out := l.ranges[:0]
	lo, paren := 0, 0
	stack := l.stack[:0] // 'D' declaration section awaiting BEGIN, 'B' open block
	subprog := false
	for i := 0; i < len(l.toks); i++ {
		tk := l.toks[i]
		switch tk.kind {
		case tkPunct:
			switch s[tk.start] {
			case '(':
				paren++
			case ')':
				if paren > 0 {
					paren--
				}
			case ';':
				if !useBlocks || len(stack) == 0 && paren == 0 {
					out = append(out, stmtRange{lo, i})
					lo = i + 1
					paren = 0
				}
				subprog = false
			}
			continue
		case tkOp:
			// SQL*Plus and SQLcl end a block with a "/" on a line of its own.
			if s[tk.start] == '/' && tk.end-tk.start == 1 && t.aloneOnLine(i) {
				out = append(out, stmtRange{lo, i})
				lo = i + 1
				paren = 0
				stack = stack[:0]
				subprog = false
			}
			continue
		case tkWord:
		default:
			continue
		}
		if !useBlocks {
			continue
		}
		switch tk.kw {
		case kwDelimiter:
			if i == lo {
				// MySQL client directive: the rest of the line is not SQL.
				j := i + 1
				for j < len(l.toks) && !strings.ContainsAny(s[l.toks[j-1].end:l.toks[j].start], "\r\n") {
					j++
				}
				i = j - 1
				lo = j
			}
		case kwBegin:
			if paren == 0 && t.beginIsBlock(i) {
				if n := len(stack); n > 0 && stack[n-1] == 'D' {
					stack[n-1] = 'B'
				} else {
					stack = append(stack, 'B')
				}
			}
		case kwCase:
			stack = append(stack, 'B')
		case kwEnd:
			if i+1 < len(l.toks) && l.toks[i+1].kind == tkWord {
				switch l.toks[i+1].kw {
				case kwIf, kwLoop, kwWhile, kwRepeat, kwFor:
					continue
				case kwCase:
					i++
				}
			}
			if n := len(stack); n > 0 {
				stack = stack[:n-1]
			}
		case kwProcedure, kwFunction, kwPackage, kwTrigger:
			subprog = true
		case kwAs:
			if subprog && paren == 0 && i+1 < len(l.toks) && l.toks[i+1].kind == tkWord {
				stack = append(stack, 'D')
				subprog = false
			}
		case kwDeclare:
			if (i == lo || subprog) && t.declareStartsBlock(i) {
				stack = append(stack, 'D')
				subprog = false
			}
		case kwIs:
			if subprog && paren == 0 && i+1 < len(l.toks) && l.toks[i+1].kind == tkWord {
				stack = append(stack, 'D')
				subprog = false
			}
		}
	}
	l.stack = stack[:0]
	if useBlocks && (len(stack) != 0 || paren != 0) {
		l.ranges = out[:0]
		return nil, false
	}
	out = append(out, stmtRange{lo, len(l.toks)})
	l.ranges = out
	return out, true
}

// findStacked reports the first statement after the first one that changes
// data, schema, privileges or the server, or reaches files, networks and
// programs (stackedCritical). Other follow-on statements (a second SELECT,
// DDL, SET, a transaction statement) are an ordinary script and are not
// reported, as on origin/main.
func (t *textScan) findStacked(ranges []stmtRange) {
	if len(ranges) < 2 {
		return
	}
	l, s := t.l, t.sql
	// Statement bodies are scanned only after a plain query: a script that
	// opens with a block or a CREATE is a deployment script whose blocks are
	// expected to hold DML.
	t.bodyScan = ranges[0].lo < ranges[0].hi && t.plainQuery(ranges[0].lo)
	for ri, r := range ranges {
		if ri == 0 || r.lo >= r.hi || !t.stackedCritical(r) {
			continue
		}
		end := r.lo + 2
		if end > r.hi || l.toks[end-1].kind == tkStr {
			end = r.lo + 1 // not ATTACH 'host=h password=x'
		}
		snippet := "; " + s[l.toks[r.lo].start:l.toks[end-1].end]
		off := l.toks[r.lo].start
		if semi := r.lo - 1; semi >= 0 && l.punct(s, semi, ';') {
			off = l.toks[semi].start
		}
		t.sink.add(int(off), SeverityCritical, PatternStackedQuery, "stacked"+string(SeverityCritical),
			"Stacked statement detected: "+excerpt(snippet),
			"Stacked query injection: an additional statement follows the first",
			"Block semicolons in user input or use parameterized queries")
		return
	}
}

// plainQuery reports whether the statement at token lo is a query or DML
// statement rather than a block or a DDL/script statement.
func (t *textScan) plainQuery(lo int) bool {
	switch t.l.toks[lo].kw {
	case kwBegin, kwDeclare, kwCreate, kwAlter, kwDrop:
		return false
	}
	return true
}

// criticalVerbs lead statements that change data, schema, privileges or the
// server, or that reach files, networks and programs.
var criticalVerbs = map[string]bool{
	"drop": true, "delete": true, "truncate": true, "update": true, "insert": true,
	"alter": true, "exec": true, "execute": true, "copy": true, "system": true,
	"unload": true, "export": true, "attach": true, "pragma": true,
	"grant": true, "revoke": true, "replace": true, "merge": true, "call": true,
	"load": true, "vacuum": true, "waitfor": true, "shutdown": true, "kill": true,
	"backup": true, "restore": true, "rename": true, "put": true, "remove": true,
}

// criticalCreate lists CREATE objects that grant access.
var criticalCreate = map[string]bool{
	"role": true, "user": true, "login": true,
}

func (t *textScan) stackedCritical(r stmtRange) bool {
	l, s := t.l, t.sql
	first := l.toks[r.lo]
	if first.kind != tkWord {
		return false
	}
	w := s[first.start:first.end]
	if ok, _ := lookupFold(criticalVerbs, w); ok {
		return true
	}
	next := func(k int) string {
		if r.lo+k < r.hi && l.toks[r.lo+k].kind == tkWord {
			return s[l.toks[r.lo+k].start:l.toks[r.lo+k].end]
		}
		return ""
	}
	switch first.kw {
	case kwCreate:
		ok, _ := lookupFold(criticalCreate, next(1))
		return ok
	case kwSet:
		return strings.EqualFold(next(1), "role") || strings.EqualFold(next(1), "session") && strings.EqualFold(next(2), "authorization")
	case kwBegin, kwDeclare:
		if !t.bodyScan {
			return false
		}
		// An anonymous block: the statements inside run as part of it.
		for i := r.lo + 1; i < r.hi; i++ {
			prev := l.toks[i-1]
			if prev.kind == tkPunct && s[prev.start] != ';' || prev.kind != tkPunct && prev.kw != kwBegin && prev.kw != kwThen && prev.kw != kwElse {
				continue
			}
			if l.toks[i].kind == tkWord {
				if ok, _ := lookupFold(criticalVerbs, s[l.toks[i].start:l.toks[i].end]); ok {
					return true
				}
			}
		}
	case kwSelect, kwWith:
		// A CTE feeding a data-changing statement.
		depth := 0
		for i := r.lo; i < r.hi; i++ {
			switch {
			case l.punct(s, i, '('):
				depth++
			case l.punct(s, i, ')') && depth > 0:
				depth--
			case depth == 0 && first.kw == kwWith && (l.word(i, kwDelete) || l.word(i, kwUpdate) || l.word(i, kwInsert)):
				return true
			}
		}
		// A stacked SELECT that calls a server-administration or file function.
		for i := r.lo; i < r.hi; i++ {
			if l.toks[i].kind == tkWord {
				w := s[l.toks[i].start:l.toks[i].end]
				if len(w) > 7 && strings.EqualFold(w[:7], "system$") {
					return true
				}
			}
		}
		for i := r.lo; i+1 < r.hi; i++ {
			if l.word(i, kwInto) && l.toks[i+1].kind == tkWord {
				if n := strings.ToLower(s[l.toks[i+1].start:l.toks[i+1].end]); n == "outfile" || n == "dumpfile" {
					return true
				}
			}
		}
	}
	return false
}

// findUnions reports UNION SELECT with an injection fingerprint. A UNION of
// ordinary tables is not a finding.
func (t *textScan) findUnions(lo, hi int) {
	l, s := t.l, t.sql
	if l.kwSeen&(1<<kwUnion) == 0 {
		return
	}
	for i := lo; i < hi; i++ {
		if !l.word(i, kwUnion) {
			continue
		}
		j := i + 1
		if l.word(j, kwAll) || l.word(j, kwDistinct) {
			j++
		}
		for l.punct(s, j, '(') {
			j++
		}
		if !l.word(j, kwSelect) {
			continue
		}
		end := t.branchEnd(j, hi)
		sev, pat, why := t.unionFingerprint(j, end, t.leftIsLiteral(i, lo))
		if why == "" && t.frag {
			sev, pat, why = SeverityHigh, PatternUnionGeneric, "UNION appended to an injected string"
		}
		if why == "" {
			continue
		}
		key := "union" + string(pat)
		t.sink.add(int(l.toks[i].start), sev, pat, key,
			"UNION SELECT with injection fingerprint ("+why+"): "+excerpt(s[l.toks[i].start:l.toks[min(end, hi)-1].end]),
			unionRisk(pat),
			"Use parameterized queries and block system table access")
	}
}

func unionRisk(p PatternType) string {
	if p == PatternUnionInjection {
		return "UNION-based SQL injection with injection fingerprint (system table or NULL padding)"
	}
	return "Possible UNION-based data extraction; review for legitimacy"
}

// leftIsLiteral reports whether the SELECT branch that ends at the UNION at
// token i reads no table (no FROM at its nesting level), as in a row constructor
// "SELECT 1, 2 UNION ALL SELECT 3, 4".
func (t *textScan) leftIsLiteral(i, lo int) bool {
	l, s := t.l, t.sql
	depth := 0
	for k := i - 1; k >= lo; k-- {
		tk := l.toks[k]
		switch {
		case tk.kind == tkPunct && s[tk.start] == ')':
			depth++
		case tk.kind == tkPunct && s[tk.start] == '(':
			if depth == 0 {
				return false
			}
			depth--
		case depth > 0:
		case tk.kind == tkWord && tk.kw == kwFrom:
			return false
		case tk.kind == tkWord && tk.kw == kwSelect:
			return true
		}
	}
	return false
}

// branchEnd returns the end of the SELECT branch that starts at token j: the
// next set operator, semicolon or closing parenthesis at the same level.
func (t *textScan) branchEnd(j, hi int) int {
	l, s := t.l, t.sql
	depth := 0
	for k := j; k < hi; k++ {
		tk := l.toks[k]
		switch {
		case tk.kind == tkPunct && s[tk.start] == '(':
			depth++
		case tk.kind == tkPunct && s[tk.start] == ')':
			if depth == 0 {
				return k
			}
			depth--
		case tk.kind == tkPunct && s[tk.start] == ';' && depth == 0:
			return k
		case tk.kind == tkWord && depth == 0 && k > j:
			switch tk.kw {
			case kwUnion, kwIntersect, kwExcept, kwMinus:
				return k
			}
		}
	}
	return hi
}

// unionFingerprint inspects the SELECT branch [j, end).
func (t *textScan) unionFingerprint(j, end int, leftLiteral bool) (Severity, PatternType, string) {
	l, s := t.l, t.sql
	nullCols, numCols, cols := 0, 0, 0
	inList, expectCol := true, true
	depth := 0
	catalog, meta, sensitive := "", "", ""
	for k := j + 1; k < end; k++ {
		tk := l.toks[k]
		text := s[tk.start:tk.end]
		if tk.kind == tkWord && tk.kw == kwFrom && depth == 0 {
			inList = false
		}
		if tk.kind == tkPunct {
			switch text {
			case "(":
				depth++
			case ")":
				depth--
			case ",":
				if depth == 0 && inList {
					expectCol = true
				}
			}
		}
		if tk.kind == tkWord && (tk.kw == kwDistinct || tk.kw == kwAll) && k == j+1 {
			continue
		}
		if inList && depth == 0 && expectCol && tk.kind != tkPunct {
			expectCol = false
			cols++
			nextIsEnd := k+1 >= end || l.punct(s, k+1, ',') || l.word(k+1, kwFrom)
			switch {
			case tk.kind == tkWord && tk.kw == kwNull && nextIsEnd:
				nullCols++
			case tk.kind == tkNum && nextIsEnd:
				numCols++
			}
		}
		if tk.kind != tkWord {
			continue
		}
		if catalog == "" {
			if n := catalogName(text); n != "" {
				catalog = n
			} else if k+1 < end && l.punct(s, k+1, '.') {
				if q := strings.ToLower(text); q == "sys" || q == "system" || q == "mysql" || q == "master" || q == "msdb" || q == "tempdb" {
					catalog = q + "."
				}
			}
		}
		if meta == "" {
			if isMetaWord(text, k+1 < end && l.punct(s, k+1, '(')) {
				meta = text
			}
		}
		if sensitive == "" {
			if ok, _ := lookupFold(sensitiveColumns, text); ok {
				sensitive = text
			}
		}
	}
	switch {
	case catalog != "":
		return SeverityCritical, PatternUnionInjection, "system catalog " + catalog
	case nullCols >= 2:
		return SeverityCritical, PatternUnionInjection, "NULL-padded columns"
	case meta != "":
		return SeverityCritical, PatternUnionInjection, "server metadata " + meta
	case numCols >= 2 && numCols == cols && !leftLiteral:
		return SeverityHigh, PatternUnionGeneric, "numeric column-count probe"
	case sensitive != "":
		return SeverityHigh, PatternUnionGeneric, "credential column " + sensitive
	}
	return "", "", ""
}

// catalogPrefixes name system catalogs and metadata tables in the supported
// dialects: ANSI/PostgreSQL/MySQL/SQL Server/Oracle/SQLite/ClickHouse.
var catalogWords = map[string]bool{
	"information_schema": true, "pg_catalog": true, "performance_schema": true,
	"sqlite_master": true, "sqlite_schema": true, "sqlite_temp_master": true,
	"sqlite_temp_schema": true, "sysobjects": true, "syscolumns": true,
	"sysusers": true, "syslogins": true, "sysdatabases": true, "sysprocesses": true,
	"all_users": true, "all_tables": true, "all_tab_columns": true, "all_objects": true,
	"all_views": true, "all_source": true, "user_users": true, "user_tables": true,
	"user_tab_columns": true, "user_objects": true, "dba_users": true, "dba_tables": true,
	"dba_tab_columns": true, "dba_objects": true, "dba_role_privs": true, "dba_sys_privs": true,
	"dba_source": true, "pg_user": true, "pg_shadow": true, "pg_roles": true,
	"pg_authid": true, "pg_tables": true, "pg_database": true, "pg_class": true,
	"pg_proc": true, "pg_namespace": true, "pg_attribute": true, "pg_views": true,
	"pg_stat_activity": true, "pg_settings": true, "pg_group": true,
}

// catalogName returns the catalog a word names, or "".
func catalogName(w string) string {
	if ok, _ := lookupFold(catalogWords, w); ok {
		return strings.ToLower(w)
	}
	if len(w) > 2 && (w[0] == 'v' || w[0] == 'V') && w[1] == '$' {
		return strings.ToLower(w) // Oracle dynamic performance views
	}
	return ""
}

// isMetaWord reports whether w reads server identity or version.
func isMetaWord(w string, call bool) bool {
	if len(w) > 2 && w[0] == '@' && w[1] == '@' {
		return true
	}
	if ok, _ := lookupFold(metaNames, w); ok {
		return true
	}
	if call {
		ok, _ := lookupFold(metaCalls, w)
		return ok
	}
	return false
}

var metaNames = map[string]bool{
	"current_user": true, "session_user": true, "system_user": true, "current_catalog": true,
	"current_database": true, "current_schema": true,
}

var metaCalls = map[string]bool{
	"version": true, "user": true, "database": true, "schema": true, "db_name": true,
	"user_name": true, "host_name": true, "suser_name": true, "sqlite_version": true,
	"current_setting": true, "inet_server_addr": true, "pg_backend_pid": true,
}

var sensitiveColumns = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "pass": true, "password_hash": true,
	"secret": true, "api_key": true, "apikey": true, "access_token": true, "auth_token": true,
	"credit_card": true, "creditcard": true, "card_number": true, "cvv": true, "ssn": true,
	"private_key": true, "salt": true, "hashed_password": true, "user_password": true,
}

// findComments reports comments that truncate a statement in the middle of a
// clause. A comment after a complete statement is ordinary.
func (t *textScan) findComments(ranges []stmtRange) {
	l, s := t.l, t.sql
	for _, c := range l.comments {
		body := s[c.start:c.end]
		code := strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(body, "--"), "#"), " \t")
		switch {
		case !c.block && c.before > 0 && l.toks[c.before-1].kind == tkStr && int(l.toks[c.before-1].end) == c.start && !t.frag,
			!c.block && len(code) > 0 && strings.IndexByte("'\")]", code[0]) >= 0:
			t.sink.add(c.start, SeverityHigh, PatternComment, "commentquote",
				"Comment after quote/bracket (potential bypass)",
				"SQL injection via comment-based bypass", "Sanitize input to remove SQL comments")
			continue
		case c.block && c.closed && c.before > 0 && !t.frag && l.toks[c.before-1].kind == tkStr && int(l.toks[c.before-1].end) == c.start &&
			!(len(body) > 2 && body[2] == '!'):
			t.sink.add(c.start, SeverityMedium, PatternComment, "commentblockquote",
				"Block comment directly after a quote (potential bypass)",
				"SQL injection via comment-based bypass", "Sanitize input to remove SQL comments")
			continue
		case c.block && !c.closed:
			t.sink.add(c.start, SeverityMedium, PatternComment, "commentopen",
				"Unclosed block comment swallows the rest of the statement",
				"SQL injection via comment-based bypass", "Sanitize input to remove SQL comments")
			continue
		case c.block && len(body) > 3 && (body[2] == '!' || (body[2] == 'M' || body[2] == 'm') && body[3] == '!'):
			t.sink.add(c.start, SeverityMedium, PatternComment, "commentcond",
				"MySQL conditional comment (version-specific execution)",
				"SQL injection via comment-based bypass", "Sanitize input to remove SQL comments")
			continue
		}
		// "#Totals" is a T-SQL temp table or a PostgreSQL operator far more often
		// than a MySQL comment: a "#" glued to a word only counts as a comment
		// when something else already reports it.
		if !c.block && s[c.start] == '#' && c.end > c.start+1 && wordPart(s[c.start+1]) {
			continue
		}
		if why := t.truncates(c, ranges); why != "" {
			t.sink.add(c.start, SeverityHigh, PatternComment, "commenttrunc",
				"Comment truncates the statement mid-clause ("+why+")",
				"SQL injection via comment-based bypass", "Sanitize input to remove SQL comments")
		}
	}
}

// truncates explains why the comment cuts off an incomplete statement, or "".
func (t *textScan) truncates(c comment, ranges []stmtRange) string {
	l, s := t.l, t.sql
	if c.before == 0 {
		return ""
	}
	if t.frag {
		return "it closes an injected string"
	}
	prev := c.before - 1
	// Only a comment that runs to the end of the statement truncates it.
	if c.before < len(l.toks) {
		for _, r := range ranges {
			if r.lo <= prev && prev < r.hi {
				if c.before < r.hi {
					return ""
				}
				break
			}
		}
	}
	// Unclosed parenthesis in the statement before the comment.
	depth := 0
	for _, r := range ranges {
		if r.lo <= prev && prev < r.hi {
			for k := r.lo; k <= prev; k++ {
				if l.punct(s, k, '(') {
					depth++
				} else if l.punct(s, k, ')') && depth > 0 {
					depth--
				}
			}
			break
		}
	}
	if depth > 0 {
		return "unclosed parenthesis"
	}
	p := l.toks[prev]
	switch p.kind {
	case tkOp:
		return "operator without right operand"
	case tkPunct:
		if s[p.start] == ',' {
			return "list without next item"
		}
	case tkWord:
		switch p.kw {
		case kwAnd, kwOr, kwNot, kwWhere, kwHaving, kwOn, kwWhen, kwThen, kwElse, kwSet, kwIn, kwLike, kwBetween, kwIs:
			return "condition without operand"
		}
	}
	return ""
}
