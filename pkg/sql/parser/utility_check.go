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
	"maps"
	"strings"
	"sync"
	"sync/atomic"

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

// compiledForm is a form with its program, which is compiled when the form is
// first tried.
type compiledForm struct {
	form string
	prog atomic.Pointer[[]formInstr]
}

func (f *compiledForm) program() []formInstr {
	if prog := f.prog.Load(); prog != nil {
		return *prog
	}
	prog := compileForm(f.form)
	f.prog.Store(&prog)
	return prog
}

// formKey selects the forms of a statement kind in some dialects.
type formKey struct {
	kind string
	mask alterDialects
}

// maxFormKeys bounds formCache. A kind can be a word of the SQL text.
const maxFormKeys = 4096

// formCache holds the forms of the statement kinds parsed so far. A program
// pays only for the forms it uses: all of them together take megabytes. The
// map is replaced, never changed, so that readers need no lock.
var formCache struct {
	forms atomic.Pointer[map[formKey][]compiledForm]
	mu    sync.Mutex
}

func formsOf(kind string, mask alterDialects) []compiledForm {
	if forms := formCache.forms.Load(); forms != nil {
		if list, ok := (*forms)[formKey{kind, mask}]; ok {
			return list
		}
	}
	return addForms(kind, mask)
}

// addForms looks the forms of a kind up in utilityForms and caches them.
func addForms(kind string, mask alterDialects) []compiledForm {
	var list []compiledForm
	for _, table := range utilityForms {
		for i := range table {
			if f := &table[i]; f.dialects&mask != 0 && f.isKind(kind) {
				list = append(list, compiledForm{form: f.form})
			}
		}
	}
	formCache.mu.Lock()
	defer formCache.mu.Unlock()
	forms := map[formKey][]compiledForm{}
	if old := formCache.forms.Load(); old != nil {
		if len(*old) >= maxFormKeys {
			return list
		}
		maps.Copy(forms, *old)
	}
	forms[formKey{strings.Clone(kind), mask}] = list
	formCache.forms.Store(&forms)
	return list
}

// isKind reports whether kind is one of the form's kinds.
func (f *utilityForm) isKind(kind string) bool {
	for rest, more := f.kind, true; more; {
		var k string
		if k, rest, more = strings.Cut(rest, "|"); k == kind {
			return true
		}
	}
	return false
}

// unchecked is the value of the Unchecked field of a statement of that kind
// kept as written from tokens [start, end).
func (p *Parser) unchecked(kind string, start, end int) bool {
	return p.formFlags&skipStatementChecks == 0 && !p.utilityChecked(kind, start, end)
}

// utilityChecked reports whether tokens [start, end) are, as a whole, one of
// the listed forms of the statement kind in the parser's dialect. The parser
// state is unchanged.
func (p *Parser) utilityChecked(kind string, start, end int) bool {
	forms := formsOf(kind, p.alterMask())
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
	matched := false
	for i := range forms {
		m := formMatcher{p: p, prog: forms[i].program(), end: end, steps: formSteps(end - start)}
		if matched = m.match(0, start, 0); matched {
			break
		}
	}
	p.currentPos, p.currentToken = savedPos, savedTok
	return matched
}

// formSteps bounds the work spent on one form, so that backtracking stays
// linear in the length of the statement. An instruction is one step, and so is
// each token a class reads: the same long expression may be read again on
// every path that leads to it.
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
			m.steps -= next - i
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
		// The tokenizer makes @x a placeholder, like $1 and ?, or an @ and a word.
		if v := p.tokens[i].Token.Value; !strings.HasPrefix(v, "@") ||
			(p.tokens[i].Token.Type != models.TokenTypePlaceholder && !m.punctAt(i, "@") && !m.punctAt(i, "@@")) {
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
		if class == classExpr && m.plainValueAt(i) {
			return i + 1
		}
		end, err := p.subParse(i, class == classExpr)
		if err != nil {
			m.steps -= m.end - i // it may have read all of it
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
			m.steps--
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

// plainValueAt reports whether token i is a literal or an identifier that is
// a whole expression, because the statement or the list item ends after it.
// The parser would allocate a node for it.
func (m *formMatcher) plainValueAt(i int) bool {
	switch m.p.tokens[i].Token.Type {
	case models.TokenTypeNumber, models.TokenTypeSingleQuotedString, models.TokenTypeIdentifier:
		return i+1 == m.end || m.punctAt(i+1, ",") || m.punctAt(i+1, ")")
	}
	return false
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
		m.steps--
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
		m.steps--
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
		m.steps--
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
		open := i
		if i = m.p.groupEnd(i); i < 0 {
			return -1
		}
		m.steps -= i - open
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
