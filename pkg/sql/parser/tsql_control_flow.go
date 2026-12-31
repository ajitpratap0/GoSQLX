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

// tsql_control_flow.go finds where a T-SQL IF or WHILE statement ends. Its
// body is a single statement (or a BEGIN ... END block), and in scripts
// written without semicolons the statement after the body follows directly:
//
//	IF OBJECT_ID(N'dbo.t') IS NOT NULL DROP TABLE dbo.t
//	CREATE TABLE dbo.t (a INT)
//
// The legacy body parses find the end and are reused by the typed attempt.
// Any incomplete condition or failed boundary parse keeps the verbatim leaf.

package parser

import (
	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// parseTSQLConditional parses a T-SQL IF cond stmt [[;] ELSE stmt] or
// WHILE cond stmt starting at the current token. When the condition or a
// body cannot be delimited by parsing, it falls back to the verbatim scan of
// parseVerbatimArgs, which runs to the next ';' (or the end of a top-level
// BEGIN ... END body).
func (p *Parser) parseTSQLConditional(kind string) (ast.Statement, bool, error) {
	if err := p.enterRecursion(); err != nil {
		p.leaveRecursion()
		return nil, true, err
	}
	defer p.leaveRecursion()

	start := p.currentPos
	pos := p.currentLocation()
	saved := p.snapshotState()
	end, ok, typed := p.tsqlConditionalEnd(start, kind == "IF")
	if err := p.cancelledConditional(typed); err != nil {
		return nil, true, err
	}
	if !ok {
		p.restoreState(saved)
		if err := p.tsqlConditionalShapeError(start, kind); err != nil {
			return nil, true, err
		}
		p.seek(start)
		return p.parseVerbatimArgs(kind)
	}
	text := p.renderTokenRange(start, end)
	p.restoreState(saved)
	if typed != nil && !p.tsqlNestActive() && tsqlSwallowedElse(typed) {
		typed = p.tsqlRetypeConditional(start, end, kind == "IF", typed)
		if err := p.cancelledConditional(typed); err != nil {
			return nil, true, err
		}
	}
	p.seek(end)
	if typed != nil && end > len(p.tokens) {
		// A body read past the last token (a block open at the end of
		// input): there is no last token to end the span on. Keep the
		// verbatim form, as main does.
		p.releaseStatements([]ast.Statement{typed})
		typed = nil
	}
	if typed != nil {
		span := ast.StmtSpan{Pos: pos, End: p.tokens[end-1].End}
		if kind == "IF" {
			typed.StmtSpan, typed.Text = span, text
			return typed, true, nil
		}
		branch := typed.Branches[0]
		return &ast.WhileStatement{StmtSpan: span, Condition: branch.Condition, Body: branch.Then, BodyUnterminated: true, Text: text}, true, nil
	}
	return &ast.UtilityStatement{Kind: kind, Text: text, Pos: pos}, true, nil
}

// cancelledConditional returns the context's error, releasing typed, when the
// parse was cancelled. The end finder and the typing treat every error of a
// body or condition as "not typed" and fall back to the verbatim form; a
// cancellation must stop the parse instead.
func (p *Parser) cancelledConditional(typed *ast.IfStatement) error {
	err := p.contextErr()
	if err != nil && typed != nil {
		p.releaseStatements([]ast.Statement{typed})
	}
	return err
}

// tsqlSwallowedElse reports whether a branch body of typed is a verbatim
// BEGIN ... END that ran on through the ELSE after its END. That is how an
// outermost block parses when an ELSE follows it: the block scanner, which
// decides where a top-level block ends, does not stop at that ELSE, so the
// block falls back to the verbatim form and takes the rest of the chain.
func tsqlSwallowedElse(typed *ast.IfStatement) bool {
	for _, branch := range typed.Branches {
		if u, ok := branch.Then.(*ast.UtilityStatement); ok && u.Kind == "BEGIN" {
			return true
		}
	}
	return false
}

// tsqlRetypeConditional types the IF / WHILE made of tokens [start, end)
// again with the block state active over that range, as it is for an IF
// inside a block, so that a BEGIN ... END body ends at its END and the ELSE
// after it starts the next branch. end, found by the first parse, stays
// authoritative: the second parse runs in a view that ends there and is kept
// only when it ends there too, so statement boundaries do not move. It
// returns the typed tree to use, which is typed itself otherwise. Both
// parses are linear in the statement's length.
func (p *Parser) tsqlRetypeConditional(start, end int, isIf bool, typed *ast.IfStatement) *ast.IfStatement {
	saved := p.snapshotState()
	unbalanced, blockWork := p.tsqlUnbalanced, p.openBlockWork
	view := p.enterTokenView(end)
	p.tsqlNestBegin(start, end)
	p.seek(start)
	retypedEnd, ok, retyped := p.tsqlConditionalEnd(start, isIf)
	p.tsqlNest.reset()
	p.leaveTokenView(&view)
	p.restoreState(saved)
	p.tsqlUnbalanced, p.openBlockWork = unbalanced, blockWork
	if !ok || retyped == nil || retypedEnd != end {
		if retyped != nil {
			p.releaseStatements([]ast.Statement{retyped})
		}
		return typed
	}
	p.releaseStatements([]ast.Statement{typed})
	return retyped
}

// tsqlConditionalEnd returns the index of the token after the IF / WHILE
// statement that begins at start. An ELSE IF chain is followed in a loop:
// each ELSE IF is the last statement of the IF before it, so the chain
// ends where its last branch ends, and parsing it branch by branch keeps a
// chain of thousands of branches within the recursion limit and linear.
func (p *Parser) tsqlConditionalEnd(start int, isIf bool) (end int, ok bool, typed *ast.IfStatement) {
	// Reuse exactly the statements the legacy end finder parses. Parsing them
	// again at each nesting level would take exponential time. Conditions do
	// not participate in end finding; their failure only discards the typed tree.
	// One allocation holds the statement, its first branch and the branch
	// list of an IF without ELSE IF, the common case.
	node := &struct {
		stmt   ast.IfStatement
		branch ast.IfBranch
		list   [1]*ast.IfBranch
	}{}
	typed = &node.stmt
	typed.Branches = node.list[:0]
	typeOK := true
	defer func() {
		if !ok || !typeOK {
			p.releaseStatements([]ast.Statement{typed})
			typed = nil
		}
	}()
	for {
		body, found := p.tsqlConditionEnd(start)
		if !found {
			return 0, false, typed
		}
		stmt, bodyEnd, found := p.tsqlBodyEnd(body, isIf)
		if !found {
			return 0, false, typed
		}
		if typeOK {
			condition, complete := p.tsqlTypedCondition(start+1, body)
			if complete {
				branch := &node.branch
				if len(typed.Branches) > 0 {
					branch = new(ast.IfBranch)
				}
				*branch = ast.IfBranch{Condition: condition, Then: stmt, Pos: p.tokens[start].Start}
				typed.Branches = append(typed.Branches, branch)
			} else {
				typeOK = false
				p.releaseStatements([]ast.Statement{stmt})
			}
		} else {
			p.releaseStatements([]ast.Statement{stmt})
		}
		end = bodyEnd
		if !isIf {
			return end, true, typed
		}
		// IF cond stmt; ELSE stmt: a ';' may close the first branch.
		j := end
		if j < len(p.tokens) && p.tokens[j].Token.Type == models.TokenTypeSemicolon &&
			p.utilityWord(j+1) == "ELSE" {
			j++
		}
		if typeOK && j == end {
			// No ';' before ELSE, or the body ends the statement: its
			// terminator, if any, is the statement's.
			typed.Unterminated.Mark(len(typed.Branches) - 1)
		}
		if p.utilityWord(j) != "ELSE" {
			return end, true, typed
		}
		if p.utilityWord(j+1) != "IF" {
			stmt, end, ok = p.tsqlBodyEnd(j+1, false)
			if typeOK && ok {
				typed.Else = stmt
				typed.Unterminated.Mark(len(typed.Branches))
			} else if stmt != nil {
				p.releaseStatements([]ast.Statement{stmt})
			}
			return end, ok, typed
		}
		start = j + 1 // ELSE IF: the next branch of the chain
	}
}

// tsqlConditionEnd returns the index of the first token of the body of the
// IF / WHILE at start: the first word outside parentheses that starts a
// statement. The condition never ends at ';' or the end of the input.
func (p *Parser) tsqlConditionEnd(start int) (int, bool) {
	depth := 0
	for i := start + 1; i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
			continue
		case models.TokenTypeRParen:
			depth--
			if depth < 0 {
				return 0, false
			}
			continue
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return 0, false
		}
		if depth != 0 {
			continue
		}
		if _, ok := p.batchSeparatorEnd(i); ok {
			return 0, false
		}
		if i > start+1 && p.startsNewStatement(i, start) {
			return i, true
		}
	}
	return 0, false
}

// tsqlBodyEnd parses the body statement starting at index i and returns
// the index of the token after it. The body must be followed by the end of
// the input, a ';', a GO line, ELSE (when elseOK) or the start of another
// statement; anything else means the parser read the body differently from
// SQL Server, and the caller falls back to the verbatim scan.
func (p *Parser) tsqlBodyEnd(i int, elseOK bool) (ast.Statement, int, bool) {
	if i >= len(p.tokens) {
		return nil, 0, false
	}
	switch p.tokens[i].Token.Type {
	case models.TokenTypeSemicolon, models.TokenTypeEOF:
		return nil, 0, false
	}
	p.seek(i)
	p.markImplicitEnd(i)
	stmt, err := p.parseStatement()
	accepted := false
	defer func() {
		if !accepted && stmt != nil {
			p.releaseStatements([]ast.Statement{stmt})
		}
	}()
	if err != nil {
		return nil, 0, false
	}
	end := p.currentPos
	if end <= i {
		return nil, 0, false
	}
	switch {
	case end >= len(p.tokens),
		p.tokens[end].Token.Type == models.TokenTypeSemicolon,
		p.tokens[end].Token.Type == models.TokenTypeEOF,
		elseOK && p.utilityWord(end) == "ELSE",
		p.implicitStartAt(end):
		accepted = true
		return stmt, end, true
	}
	return nil, 0, false
}

// parserState is the part of the parser state that a speculative parse
// may change.
type parserState struct {
	depth                     int32
	implicitEnd               int32
	dmlReturning, inConnectBy bool
}

func (p *Parser) snapshotState() parserState {
	return parserState{
		depth: p.depth, implicitEnd: p.implicitEnd,
		dmlReturning: p.dmlReturning, inConnectBy: p.inConnectBy,
	}
}

func (p *Parser) restoreState(s parserState) {
	p.depth, p.implicitEnd = s.depth, s.implicitEnd
	p.dmlReturning, p.inConnectBy = s.dmlReturning, s.inConnectBy
}

// unmatchedEndError reports an END at the current token that closes no
// BEGIN ... END block.
func (p *Parser) unmatchedEndError() error {
	return p.unbalancedError(goerrors.InvalidSyntaxError("END without a matching BEGIN", p.currentLocation(), ""))
}

// unbalancedError records err as an unbalanced-block error, which T-SQL block
// fallback must not swallow (see tsqlHardError), and returns it unchanged.
func (p *Parser) unbalancedError(err error) error {
	p.tsqlUnbalanced = err
	return err
}

// tsqlConditionalShapeError checks an IF / WHILE statement starting at
// token index start that tsqlConditionalEnd could not delimit and is kept
// verbatim: its condition must be followed by a statement, and an ELSE by
// another. The statement runs to the first top-level ';', the end of the
// input or a GO line.
func (p *Parser) tsqlConditionalShapeError(start int, kind string) error {
	depth := 0
	body := false
	for i := start + 1; i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
			continue
		case models.TokenTypeRParen:
			depth--
			continue
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			if depth <= 0 {
				return p.tsqlMissingBody(body, i, kind)
			}
			continue
		}
		if depth != 0 {
			continue
		}
		if _, ok := p.batchSeparatorEnd(i); ok {
			return p.tsqlMissingBody(body, i, kind)
		}
		switch w := p.utilityWord(i); {
		case w == "ELSE":
			if !body {
				p.seek(i)
				return p.expectedError("statement after " + kind + " condition")
			}
			if next := p.utilityWord(i + 1); next == "ELSE" || next == "END" || p.tsqlBatchEndAt(i+1) {
				p.seek(i + 1)
				return p.expectedError("statement after ELSE")
			}
		case i > start+1 && w != "END" && (implicitStartWords[w] || tsqlMoreStatementWords[w]):
			body = true
		}
	}
	return p.tsqlMissingBody(body, len(p.tokens), kind)
}

// tsqlMissingBody returns the error for an IF / WHILE condition that runs
// into token index i without a statement after it.
func (p *Parser) tsqlMissingBody(body bool, i int, kind string) error {
	if body {
		return nil
	}
	p.seek(i)
	return p.expectedError("statement after " + kind + " condition")
}

// tsqlBatchEndAt reports whether the token at index i ends the statement:
// a ';', the end of the input or a GO line.
func (p *Parser) tsqlBatchEndAt(i int) bool {
	if i >= len(p.tokens) {
		return true
	}
	switch p.tokens[i].Token.Type {
	case models.TokenTypeSemicolon, models.TokenTypeEOF:
		return true
	}
	_, ok := p.batchSeparatorEnd(i)
	return ok
}
