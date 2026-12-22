// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// parseTSQLBody parses children without recording top-level source boundaries.
// The caller consumes END and checks its optional TRY/CATCH qualifier.
//
// The END that closes the body is found once, and the body's statements are
// parsed in a token view that ends just before it, so a utility leaf cannot
// consume its parent's END. Both are linear in the body's length.
//
// opener is the index of the BEGIN that opens the body.
//
// open marks the body statements that no ';' follows in the source (see
// ast.BlockStatement.Unterminated); it is empty when every one has its ';'.
func (p *Parser) parseTSQLBody(terminator string, opener int) (body []ast.Statement, open ast.StatementMarks, err error) {
	closeAt := p.tsqlBodyClose(p.currentPos, opener)
	view := p.enterTokenView(closeAt)
	body, open, err = p.parseTSQLBodyStatements(terminator, closeAt)
	p.leaveTokenView(&view)
	return body, open, err
}

func (p *Parser) parseTSQLBodyStatements(terminator string, closeAt int) ([]ast.Statement, ast.StatementMarks, error) {
	// The statements are collected on the stack shared by the bodies being
	// parsed (a nested body's statements are pushed above and popped before
	// this body's next one), then copied out once at their final length.
	if p.tsqlNest == nil {
		p.tsqlNest = &tsqlNestState{}
	}
	n := p.tsqlNest
	mark := len(n.bodies)
	defer n.popBodies(mark)
	var open ast.StatementMarks
	fail := func(err error) ([]ast.Statement, ast.StatementMarks, error) {
		p.releaseStatements(n.bodies[mark:])
		return nil, ast.StatementMarks{}, err
	}
	for {
		if p.currentPos >= closeAt && closeAt < len(p.tokens) {
			return n.bodyFrom(mark), open, nil // the closing END, hidden by the view
		}
		if p.isType(models.TokenTypeSemicolon) {
			p.advance()
			continue
		}
		if p.utilityWord(p.currentPos) == "END" {
			return n.bodyFrom(mark), open, nil
		}
		if p.isType(models.TokenTypeEOF) {
			return fail(p.unbalancedError(p.expectedError(terminator)))
		}
		if _, ok := p.batchSeparatorEnd(p.currentPos); ok {
			return fail(p.unbalancedError(p.expectedError(terminator)))
		}

		start, pos := p.currentPos, p.currentLocation()
		saved := p.snapshotState()
		p.markImplicitEnd(start)
		stmt, err := p.parseStatement()
		if err != nil || p.currentPos <= start {
			if stmt != nil {
				p.releaseStatements([]ast.Statement{stmt})
			}
			if p.tsqlHardError(err) {
				return fail(err)
			}
			p.restoreState(saved)
			end := p.tsqlLeafEnd(start)
			stmt = &ast.UtilityStatement{
				Kind: p.utilityWord(start), Text: p.renderTokenRange(start, end), Pos: pos,
			}
			p.seek(end)
		}
		n.bodies = append(n.bodies, p.tsqlBodyLabel(start, stmt))
		if !p.isType(models.TokenTypeSemicolon) && !p.requiresTerminator(stmt) {
			// No ';' in the source: SQL() writes none either.
			open.Mark(len(n.bodies) - 1 - mark)
		}
	}
}

// bodyFrom returns a copy of the body statements stacked from mark on, nil
// when there are none.
func (n *tsqlNestState) bodyFrom(mark int) []ast.Statement {
	if len(n.bodies) == mark {
		return nil
	}
	return append([]ast.Statement(nil), n.bodies[mark:]...)
}

// popBodies drops the body statements stacked from mark on.
func (n *tsqlNestState) popBodies(mark int) {
	clear(n.bodies[mark:])
	n.bodies = n.bodies[:mark]
}

// tsqlBodyLabel types a label (name:) read inside a block as a
// *ast.LabelStatement, so that it renders as "name:" and not as a statement
// that needs a terminator. Top-level labels stay verbatim utility statements.
func (p *Parser) tsqlBodyLabel(start int, stmt ast.Statement) ast.Statement {
	util, ok := stmt.(*ast.UtilityStatement)
	if !ok || util.Kind != "LABEL" || !p.isTSQLLabelAt(start) {
		return stmt
	}
	label := &ast.LabelStatement{
		StmtSpan: ast.StmtSpan{Pos: util.Pos, End: p.tokens[start+1].End},
		Name:     p.tokens[start].Token.Value,
	}
	p.releaseStatements([]ast.Statement{stmt})
	return label
}

// limitTokenView hides the tokens from index limit on, replacing the token
// at limit with an EOF so that FROM-less SELECT validation and utility scans
// stop there, and returns the function that restores the full view. It only
// writes storage the parser may write: lent tokens (see parseLent) or
// tokenBuf. Any other caller's token slice is first copied into tokenBuf,
// once per parse, and the parser keeps using that copy.
func (p *Parser) limitTokenView(limit int) (restore func()) {
	view := p.enterTokenView(limit)
	return func() { p.leaveTokenView(&view) }
}

// tokenView is a token view entered by enterTokenView: what leaveTokenView
// needs to restore the view it replaced.
type tokenView struct {
	tokens            []models.TokenWithSpan // the full view, nil when no view was entered
	limit             int
	boundary          models.TokenWithSpan
	prevEnd, prevLine int32
}

// enterTokenView is limitTokenView without the closure: the caller passes
// the result to leaveTokenView.
func (p *Parser) enterTokenView(limit int) tokenView {
	tokens := p.tokens
	if limit >= len(tokens) {
		return tokenView{}
	}
	if !p.lent && (len(p.tokenBuf) == 0 || &tokens[0] != &p.tokenBuf[0]) {
		clear(p.tokenBuf) // keeps tokenBuf[len:cap] zeroed
		p.tokenBuf = append(p.tokenBuf[:0], tokens...)
		tokens = p.tokenBuf
	}
	view := tokenView{tokens: tokens, limit: limit, boundary: tokens[limit], prevEnd: p.viewEnd, prevLine: p.viewEndLine}
	tokens[limit] = models.TokenWithSpan{Start: view.boundary.Start, End: view.boundary.Start}
	p.tokens = tokens[:limit+1]
	p.viewEnd, p.viewEndLine = int32(limit+1), int32(view.boundary.Start.Line)
	p.seek(p.currentPos)
	return view
}

// leaveTokenView restores the token view enterTokenView replaced.
func (p *Parser) leaveTokenView(view *tokenView) {
	if view.tokens == nil {
		return
	}
	view.tokens[view.limit] = view.boundary
	p.tokens = view.tokens
	p.viewEnd, p.viewEndLine = view.prevEnd, view.prevLine
	p.seek(p.currentPos)
}

// tsqlBodyClose returns the index of the END that closes the body starting
// at start (EOF or a batch separator if there is none).
//
// The scan of an enclosing body already matched every BEGIN ... END inside it
// (see tsqlNestState), so a nested body does not rescan its subtree.
func (p *Parser) tsqlBodyClose(start, opener int) int {
	if end, ok := p.tsqlNest.closeOf(opener); ok {
		return end
	}
	return p.tsqlScanEnd(start, scanBodyClose)
}

// tsqlLeafEnd bounds a soft failure by the existing implicit-start rules,
// semicolons, batch ends, and the END belonging to the enclosing container.
func (p *Parser) tsqlLeafEnd(start int) int {
	return p.tsqlScanEnd(start, scanFailedLeaf)
}

type tsqlScanMode uint8

const (
	scanStatement  tsqlScanMode = iota // the end of the statement at start
	scanFailedLeaf                     // as scanStatement, also stopping at any implicit start
	scanBodyClose                      // only the END that closes the enclosing body
)

func (p *Parser) tsqlScanEnd(start int, mode tsqlScanMode) int {
	failed := mode == scanFailedLeaf
	record := mode == scanBodyClose && p.tsqlNestActive()
	if record {
		p.tsqlNest.stack = p.tsqlNest.stack[:0]
	}
	paren, cases := 0, 0
	net := 0 // parentheses opened minus closed, without clamping at zero
	blk := p.newBlockScan()
	policy := p.implicitEndPolicy(start)
	conditional := p.utilityWord(start) == "IF" || p.utilityWord(start) == "WHILE"
	grantee := false
	for i := start; i < len(p.tokens); i++ {
		typ := p.tokens[i].Token.Type
		if typ == models.TokenTypeEOF {
			return i
		}
		if _, ok := p.batchSeparatorEnd(i); ok {
			return i
		}
		if paren == 0 && blk.depth == 0 {
			word := p.utilityWord(i)
			if i > start && p.tokens[i-1].Token.Type == models.TokenTypePeriod {
				word = "" // qualified names such as t.end are not closers
			}
			if word == "END" && cases == 0 {
				return i
			}
			if mode == scanBodyClose {
				// fall through to CASE and block tracking only
			} else if typ == models.TokenTypeSemicolon {
				if conditional && p.utilityWord(i+1) == "ELSE" {
					continue // the semicolon closes a branch, not the IF
				}
				return i
			} else if cases == 0 && i > start && (p.implicitEndAt(i, start, policy, &blk, grantee) ||
				(failed && policy == implicitNone && p.implicitStartAt(i))) {
				return i
			}
			switch word {
			case "CASE":
				cases++
			case "END":
				cases--
			case "TO", "FROM":
				grantee = true
			}
		}
		switch typ {
		case models.TokenTypeLParen:
			paren++
			net++
		case models.TokenTypeRParen:
			if paren > 0 {
				paren--
			}
			net--
			if record {
				p.tsqlNest.parenDipped(net)
			}
		}
		// CASE outside a block is tracked above; inside it blockScan owns it.
		if cases == 0 {
			depth := blk.depth
			at := i
			i = blk.token(p, i)
			if record && blk.depth != depth {
				if blk.depth > depth {
					begin := -1
					if p.utilityWord(at) == "BEGIN" {
						begin = at
					}
					p.tsqlNest.opened(begin, net)
				} else {
					p.tsqlNest.closed(at, net)
				}
			}
		}
	}
	return len(p.tokens)
}
