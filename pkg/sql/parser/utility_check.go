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

// utility_check.go decides whether a statement that is kept as written was
// checked. The parser accepts the utility statements (SET, SHOW, LOAD DATA,
// CREATE ROLE, ALTER TABLE ... actions, ...) leniently and keeps their text.
// Afterwards the text is compared with the statement forms listed in
// utility_check_forms.go: when one of them covers the whole statement it was
// checked, otherwise the node is marked Unchecked and AST.UncheckedStatements
// reports it. A form missing from the list therefore never rejects a
// statement, it only leaves it reported as not checked.
//
// The forms are written in the notation of the database manuals:
//
//	WORD        that keyword, unquoted, in any letter case
//	( ) , = *   that punctuation; other punctuation is quoted: '->'
//	<class>     a token class, see utilityClasses
//	$NAME       a fragment shared by several forms, see utilityFragments
//	{a | b}     one of the alternatives
//	[a | b]     one of the alternatives, or nothing
//	x...        x one or more times ([x]... is zero or more)
//	x,...       x one or more times, separated by commas
//
// A form is compiled to a small backtracking program over token indexes, so
// matching allocates nothing except where <expr> and <query> run the parser.

package parser

import (
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// utilityForm is one form of the statements of a kind.
type utilityForm struct {
	kind     string
	dialects alterDialects
	form     string
}

// utilityClass is a token class of the form notation.
type utilityClass uint8

const (
	className    utilityClass = iota // possibly qualified object name
	classID                          // single identifier or word
	classVar                         // @name, @@scope.name
	classStr                         // string literal
	classNum                         // number, optionally signed
	classVal                         // string, number, size (10M), placeholder or word
	classExpr                        // expression
	classQuery                       // whole statement
	classType                        // data type
	classCols                        // (name [, ...])
	classOpts                        // (key [=] value [, ...])
	classEqOpts                      // (key = value [[,] ...])
	classAccount                     // grantee: name, 'user'@'host', ROLE r
	classStage                       // @stage/path, file://path: tokens without spaces
)

var utilityClasses = [...]string{
	className: "name", classID: "id", classVar: "var", classStr: "str", classNum: "num",
	classVal: "val", classExpr: "expr", classQuery: "query", classType: "type",
	classCols: "cols", classOpts: "opts", classEqOpts: "eqopts", classAccount: "account",
	classStage: "stage",
}

type formOp uint8

const (
	formWord  formOp = iota // match the keyword text
	formPunct               // match the punctuation text
	formClass               // match the token class
	formSplit               // try x, then y
	formJump                // continue at x
	formEnd                 // the form ends
)

// formInstr is one instruction of a compiled form.
type formInstr struct {
	op    formOp
	class utilityClass
	x, y  int
	text  string
}

type compiledForm struct {
	dialects alterDialects
	prog     []formInstr
}

// compiledForms holds the compiled forms by statement kind. They are
// compiled on first use, so programs that parse no such statement do not pay
// for them.
var compiledForms = sync.OnceValue(func() map[string][]compiledForm {
	forms := make(map[string][]compiledForm)
	for _, table := range utilityForms {
		for _, f := range table {
			prog := compileForm(f.form)
			for kind := range strings.SplitSeq(f.kind, "|") {
				forms[kind] = append(forms[kind], compiledForm{f.dialects, prog})
			}
		}
	}
	return forms
})

// utilityChecked reports whether tokens [start, end) are, as a whole, one of
// the listed forms of the statement kind in the parser's dialect. The parser
// state is unchanged.
func (p *Parser) utilityChecked(kind string, start, end int) bool {
	forms := compiledForms()[kind]
	if len(forms) == 0 {
		return false
	}
	for end > start && end <= len(p.tokens) && p.tokens[end-1].Token.Type == models.TokenTypeEOF {
		end--
	}
	if end > len(p.tokens) {
		end = len(p.tokens)
	}
	savedPos, savedTok := p.currentPos, p.currentToken
	mask := p.alterMask()
	matched := false
	for i := range forms {
		if forms[i].dialects&mask == 0 {
			continue
		}
		m := formMatcher{p: p, prog: forms[i].prog, end: end, steps: formSteps(end - start)}
		if matched = m.match(0, start, 0); matched {
			break
		}
	}
	p.currentPos, p.currentToken = savedPos, savedTok
	return matched
}

// formSteps bounds the work spent on one form, so that backtracking stays
// linear in the length of the statement.
func formSteps(tokens int) int { return 2000 + 200*tokens }

// maxFormDepth bounds the recursion of formMatcher.match, which grows with
// the length of a list. A statement with a longer list is not checked.
const maxFormDepth = 10000

// formMatcher matches one compiled form against tokens up to end.
type formMatcher struct {
	p     *Parser
	prog  []formInstr
	end   int
	steps int
}

// match runs the program from pc at token index i.
func (m *formMatcher) match(pc, i, depth int) bool {
	if depth > maxFormDepth {
		return false
	}
	for {
		if m.steps--; m.steps < 0 {
			return false
		}
		in := &m.prog[pc]
		switch in.op {
		case formEnd:
			return i == m.end
		case formJump:
			pc = in.x
		case formSplit:
			if m.match(in.x, i, depth+1) {
				return true
			}
			pc = in.y
		case formWord:
			if !m.wordAt(i, in.text) {
				return false
			}
			i++
			pc++
		case formPunct:
			if !m.punctAt(i, in.text) {
				return false
			}
			i++
			pc++
		case formClass:
			next := m.classEnd(in.class, i)
			if next <= i || next > m.end {
				return false
			}
			i = next
			pc++
		}
	}
}

// wordAt reports whether token i is the unquoted word w.
func (m *formMatcher) wordAt(i int, w string) bool {
	if i >= m.end {
		return false
	}
	tok := &m.p.tokens[i]
	if tok.Token.Quote != 0 || len(tok.Token.Value) != len(w) || !strings.EqualFold(tok.Token.Value, w) {
		return false
	}
	return !isLiteralToken(tok.Token.Type) && !isQuotedSpan(tok)
}

// punctAt reports whether token i is the punctuation s.
func (m *formMatcher) punctAt(i int, s string) bool {
	return i < m.end && m.p.tokens[i].Token.Value == s && !isLiteralToken(m.p.tokens[i].Token.Type)
}

// isLiteralToken reports whether t is a string token, whose value may spell
// a keyword or punctuation without being one.
func isLiteralToken(t models.TokenType) bool {
	switch t {
	case models.TokenTypeString, models.TokenTypeSingleQuotedString, models.TokenTypeDoubleQuotedString,
		models.TokenTypeDollarQuotedString, models.TokenTypeNationalStringLiteral,
		models.TokenTypeEscapedStringLiteral, models.TokenTypeHexStringLiteral:
		return true
	}
	return false
}

// classEnd returns the index after the token class at token index i, or -1.
func (m *formMatcher) classEnd(class utilityClass, i int) int {
	if i >= m.end {
		return -1
	}
	p := m.p
	switch class {
	case className:
		return m.nameEnd(i)
	case classID:
		if p.isNamePartAt(i) || m.longWordAt(i) {
			return i + 1
		}
	case classVar:
		if p.tokens[i].Token.Type != models.TokenTypePlaceholder && !m.punctAt(i, "@") && !m.punctAt(i, "@@") ||
			!strings.HasPrefix(p.tokens[i].Token.Value, "@") {
			return -1
		}
		for i++; i < m.end && tokensAdjacent(&p.tokens[i-1], &p.tokens[i]) &&
			(p.isNamePartAt(i) || m.longWordAt(i) || m.punctAt(i, ".")); i++ {
		}
		return i
	case classStr:
		return m.strEnd(i)
	case classNum:
		if m.punctAt(i, "-") || m.punctAt(i, "+") {
			i++
		}
		if i < m.end && p.tokens[i].Token.Type == models.TokenTypeNumber {
			return i + 1
		}
	case classVal:
		return m.valueEnd(i)
	case classExpr, classQuery:
		end, err := p.subParse(i, class == classExpr)
		if err != nil {
			return -1
		}
		return end
	case classType:
		return m.typeEnd(i)
	case classCols:
		if !m.punctAt(i, "(") {
			return -1
		}
		for i++; ; i++ {
			if i = m.classEnd(classID, i); i < 0 {
				return -1
			}
			if m.punctAt(i, ")") {
				return i + 1
			}
			if !m.punctAt(i, ",") {
				return -1
			}
		}
	case classOpts, classEqOpts:
		return m.optionsEnd(i, class == classEqOpts, 0)
	case classAccount:
		c := txnCursor{p: p, i: i, mask: p.alterMask()}
		if c.grantee() != nil {
			return -1
		}
		return c.i
	case classStage:
		switch v := p.tokens[i].Token.Value; {
		case p.isStringAt(i):
			return i + 1
		case strings.HasPrefix(v, "@"), strings.EqualFold(v, "file"):
		default:
			return -1
		}
		for i++; i < m.end && tokensAdjacent(&p.tokens[i-1], &p.tokens[i]); i++ {
		}
		return i
	}
	return -1
}

// longWordAt reports whether token i is an unquoted word that utilityWord
// does not return because it is long or contains digits or '$'.
func (m *formMatcher) longWordAt(i int) bool {
	if i >= m.end || isLiteralToken(m.p.tokens[i].Token.Type) ||
		m.p.tokens[i].Token.Type == models.TokenTypePlaceholder {
		return false
	}
	v := m.p.tokens[i].Token.Value
	if v == "" || v[0] >= '0' && v[0] <= '9' {
		return false
	}
	for j := 0; j < len(v); j++ {
		if c := v[j]; c != '_' && c != '$' && (c < '0' || c > '9') && (c|0x20 < 'a' || c|0x20 > 'z') {
			return false
		}
	}
	return true
}

// nameEnd returns the index after the qualified name at i, or -1. BigQuery
// project names may contain dashes (my-project.ds.t).
func (m *formMatcher) nameEnd(i int) int {
	p := m.p
	for {
		if i = m.classEnd(classID, i); i < 0 {
			return -1
		}
		for p.IsBigQuery() && i+1 < m.end && m.punctAt(i, "-") &&
			tokensAdjacent(&p.tokens[i-1], &p.tokens[i]) && tokensAdjacent(&p.tokens[i], &p.tokens[i+1]) {
			i += 2
		}
		if i >= m.end || p.tokens[i].Token.Type != models.TokenTypePeriod {
			return i
		}
		i++
	}
}

func (m *formMatcher) strEnd(i int) int {
	if i >= m.end {
		return -1
	}
	if m.p.isStringAt(i) {
		return i + 1
	}
	switch m.p.tokens[i].Token.Type {
	case models.TokenTypeNationalStringLiteral, models.TokenTypeEscapedStringLiteral,
		models.TokenTypeHexStringLiteral:
		return i + 1
	case models.TokenTypeDoubleQuotedString:
		// "x" is a string in MySQL, MariaDB and BigQuery.
		if m.p.alterMask()&(dialectMySQLFamily|dialectBigQuery) != 0 {
			return i + 1
		}
	}
	return -1
}

// valueEnd returns the index after the option value at i: a string, a
// number with an optional unit (500M), a variable, a name or a word.
func (m *formMatcher) valueEnd(i int) int {
	if e := m.strEnd(i); e > 0 {
		return e
	}
	if e := m.classEnd(classNum, i); e > 0 {
		if e < m.end && tokensAdjacent(&m.p.tokens[e-1], &m.p.tokens[e]) && m.classEnd(classID, e) > 0 {
			e++
		}
		return e
	}
	if i < m.end && m.p.tokens[i].Token.Type == models.TokenTypePlaceholder {
		if e := m.classEnd(classVar, i); e > 0 {
			return e
		}
		return i + 1
	}
	return m.classEnd(className, i)
}

// maxOptionDepth bounds nested option lists and type arguments.
const maxOptionDepth = 16

// optionsEnd returns the index after the option list at i, or -1:
//
//	(key [=] value, key, ...)
//
// With eq set every option is key = value. After such an option the comma may
// be missing, as in Snowflake.
func (m *formMatcher) optionsEnd(i int, eq bool, depth int) int {
	if depth > maxOptionDepth || !m.punctAt(i, "(") {
		return -1
	}
	i++
	if eq && m.punctAt(i, ")") {
		return i + 1 // OPTIONS ()
	}
	for {
		if e := m.strEnd(i); e > 0 { // BigQuery and ClickHouse quote some keys
			i = e
		} else if i = m.nameEnd(i); i < 0 {
			return -1
		}
		switch {
		case m.punctAt(i, "="):
			if i = m.optionValueEnd(i+1, eq, depth); i < 0 {
				return -1
			}
			if !m.punctAt(i, ",") && !m.punctAt(i, ")") {
				continue
			}
		case eq:
			return -1
		case !m.punctAt(i, ",") && !m.punctAt(i, ")"):
			if i = m.optionValueEnd(i, eq, depth); i < 0 {
				return -1
			}
		}
		if m.punctAt(i, ")") {
			return i + 1
		}
		if !m.punctAt(i, ",") {
			return -1
		}
		i++
	}
}

// optionValueEnd returns the index after an option's value: a value, a
// nested option list, or a list of values in parentheses or brackets.
func (m *formMatcher) optionValueEnd(i int, eq bool, depth int) int {
	closing := ""
	switch {
	case m.punctAt(i, "("):
		if e := m.optionsEnd(i, eq, depth+1); e > 0 {
			return e
		}
		closing = ")"
	case m.punctAt(i, "["):
		closing = "]"
	default:
		return m.valueEnd(i)
	}
	if i++; m.punctAt(i, closing) {
		return i + 1
	}
	for {
		if m.punctAt(i, "(") && depth < maxOptionDepth {
			i = m.optionValueEnd(i, eq, depth+1)
		} else {
			i = m.valueEnd(i)
		}
		if i < 0 {
			return -1
		}
		if m.punctAt(i, closing) {
			return i + 1
		}
		if !m.punctAt(i, ",") {
			return -1
		}
		i++
	}
}

// typeEnd returns the index after the data type at i, or -1: a name with
// optional arguments, followed by the words that continue a type name and
// array brackets.
func (m *formMatcher) typeEnd(i int) int {
	if i = m.nameEnd(i); i < 0 {
		return -1
	}
	if m.wordAt(i, "PRECISION") || m.wordAt(i, "VARYING") {
		i++
	}
	if m.punctAt(i, "(") {
		if i = m.p.groupEnd(i); i < 0 {
			return -1
		}
	}
	if m.wordAt(i, "UNSIGNED") {
		i++
	}
	if m.wordAt(i, "WITH") || m.wordAt(i, "WITHOUT") {
		j := i + 1
		if m.wordAt(j, "LOCAL") {
			j++
		}
		if m.wordAt(j, "TIME") && m.wordAt(j+1, "ZONE") {
			i = j + 2
		}
	}
	for m.punctAt(i, "[") {
		if i++; i < m.end && m.p.tokens[i].Token.Type == models.TokenTypeNumber {
			i++
		}
		if !m.punctAt(i, "]") {
			return -1
		}
		i++
	}
	return i
}

// formCompiler translates the form notation to a program. The forms are
// constants of this package, so a mistake in one panics; TestUtilityFormsCompile
// compiles them all.
type formCompiler struct {
	src  string
	pos  int
	prog []formInstr
}

func compileForm(src string) []formInstr {
	c := &formCompiler{src: src}
	c.alternatives()
	if c.next() != "" {
		panic("parser: unbalanced utility form: " + src)
	}
	c.emit(formInstr{op: formEnd})
	return c.prog
}

func (c *formCompiler) emit(in formInstr) int {
	c.prog = append(c.prog, in)
	return len(c.prog) - 1
}

// insert puts in at index at, moving the instructions after it.
func (c *formCompiler) insert(at int, in formInstr) {
	c.prog = append(c.prog, formInstr{})
	copy(c.prog[at+1:], c.prog[at:])
	c.prog[at] = in
	for i := at + 1; i < len(c.prog); i++ {
		if op := c.prog[i].op; op == formSplit || op == formJump {
			if c.prog[i].x >= at {
				c.prog[i].x++
			}
			if op == formSplit && c.prog[i].y >= at {
				c.prog[i].y++
			}
		}
	}
}

// next returns the next symbol of the notation without consuming it.
func (c *formCompiler) next() string {
	for c.pos < len(c.src) && (c.src[c.pos] == ' ' || c.src[c.pos] == '\n' || c.src[c.pos] == '\t') {
		c.pos++
	}
	rest := c.src[c.pos:]
	switch {
	case rest == "":
		return ""
	case strings.HasPrefix(rest, ",..."):
		return ",..."
	case strings.HasPrefix(rest, "..."):
		return "..."
	case rest[0] == '<':
		return rest[:strings.IndexByte(rest, '>')+1]
	case rest[0] == '\'':
		return rest[:strings.IndexByte(rest[1:], '\'')+2]
	}
	n := 0
	if rest[0] == '$' {
		n = 1
	}
	for n < len(rest) && (rest[n] == '_' || rest[n] >= 'A' && rest[n] <= 'Z' || rest[n] >= '0' && rest[n] <= '9') {
		n++
	}
	return rest[:max(n, 1)]
}

// alternatives compiles a | b | ... up to a closing bracket.
func (c *formCompiler) alternatives() {
	start := len(c.prog)
	var jumps []int
	for {
		c.sequence()
		if c.next() != "|" {
			break
		}
		c.pos++
		c.insert(start, formInstr{op: formSplit, x: start + 1})
		jumps = append(jumps, c.emit(formInstr{op: formJump}))
		c.prog[start].y = len(c.prog)
		start = len(c.prog)
	}
	for _, j := range jumps {
		c.prog[j].x = len(c.prog)
	}
}

func (c *formCompiler) sequence() {
	for {
		sym := c.next()
		switch sym {
		case "", "|", "}", "]":
			return
		}
		c.pos += len(sym)
		c.element(sym)
	}
}

// element compiles one symbol or bracketed group and its repetition.
func (c *formCompiler) element(sym string) {
	start := len(c.prog)
	optional := false
	switch {
	case sym == "{" || sym == "[":
		c.alternatives()
		closing := "}"
		if sym == "[" {
			closing, optional = "]", true
		}
		if c.next() != closing {
			panic("parser: missing " + closing + " in utility form: " + c.src)
		}
		c.pos++
	case sym[0] == '<':
		c.emit(formInstr{op: formClass, class: utilityClassNamed(sym[1 : len(sym)-1])})
	case sym[0] == '$':
		frag, ok := utilityFragments[sym[1:]]
		if !ok {
			panic("parser: unknown utility form fragment " + sym)
		}
		sub := formCompiler{src: frag}
		sub.alternatives()
		if sub.next() != "" {
			panic("parser: unbalanced utility form fragment " + sym)
		}
		base := len(c.prog)
		for _, in := range sub.prog {
			if in.op == formSplit || in.op == formJump {
				in.x += base
				in.y += base
			}
			c.prog = append(c.prog, in)
		}
	case sym[0] == '\'':
		c.emit(formInstr{op: formPunct, text: sym[1 : len(sym)-1]})
	case sym[0] >= 'A' && sym[0] <= 'Z':
		c.emit(formInstr{op: formWord, text: sym})
	case len(sym) > 1 || sym[0]|0x20 >= 'a' && sym[0]|0x20 <= 'z':
		panic("parser: " + sym + " in a utility form is neither upper-case nor quoted")
	default:
		c.emit(formInstr{op: formPunct, text: sym})
	}
	switch c.next() {
	case "...":
		c.pos += len("...")
		c.emit(formInstr{op: formSplit, x: start, y: len(c.prog) + 1})
	case ",...":
		c.pos += len(",...")
		// L: x; split(M, end); M: ','; jump L
		c.emit(formInstr{op: formSplit, x: len(c.prog) + 1, y: len(c.prog) + 3})
		c.emit(formInstr{op: formPunct, text: ","})
		c.emit(formInstr{op: formJump, x: start})
	}
	if optional {
		c.insert(start, formInstr{op: formSplit, x: start + 1})
		c.prog[start].y = len(c.prog)
	}
}

func utilityClassNamed(name string) utilityClass {
	for i, n := range utilityClasses {
		if n == name {
			return utilityClass(i)
		}
	}
	panic("parser: unknown utility form class <" + name + ">")
}
