// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// routineParser decodes only the analysis tree. The outer parser has
// already accepted the statement and decided both its text and its end.
type routineParser struct {
	*Parser
	base    int
	text    string
	offsets []int
}

func (p *Parser) decodeRoutineBody(u *ast.UtilityStatement, start, end int, decode func(*routineParser, *ast.RoutineBody) bool) {
	if p.legacyShapes || p.names != namesEngine || start >= end {
		return
	}
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return
	}
	// Speculation must not mark the outer statement as lossy or use up
	// the block scanner's recovery budget for subsequent statements.
	saved := p.snapshotState()
	noted, lost, work := p.hasLostDelimiter, p.lostDelimiter, p.openBlockWork
	// Model-token callers may omit the trailing EOF. Give the view an
	// actual boundary token in writable storage in that case too.
	if end == len(p.tokens) {
		tokens, lent := p.tokens, p.lent
		p.tokens = make([]models.TokenWithSpan, end+1)
		copy(p.tokens, tokens)
		p.tokens[end].Start, p.tokens[end].End = tokens[end-1].End, tokens[end-1].End
		p.lent = true
		defer func() {
			p.tokens, p.lent = tokens, lent
			p.seek(end)
		}()
	}
	view := p.enterTokenView(end)
	defer func() {
		p.leaveTokenView(&view)
		p.restoreState(saved)
		p.hasLostDelimiter, p.lostDelimiter, p.openBlockWork = noted, lost, work
		p.seek(end)
	}()
	p.seek(start)
	r := routineParser{Parser: p}
	b := &ast.RoutineBody{}
	if decode(&r, b) && p.currentPos == end {
		u.Body = b
	} else {
		p.releaseStatements([]ast.Statement{&ast.UtilityStatement{Body: b}})
	}
}

// renderIndexed renders once and records each token's byte range. Even
// deeply nested blocks take their Text from a single linear rendering.
func (p *Parser) renderIndexed(start, end int, offsets []int) (string, []int) {
	var sb strings.Builder
	sb.Grow(p.tokenSourceLenHint(start, end))
	for i := start; i < end && i < len(p.tokens); i++ {
		tok := &p.tokens[i]
		if tok.Token.Type == models.TokenTypeEOF {
			break
		}
		if i > start && p.needsSpaceBefore(&p.tokens[i-1], tok) {
			sb.WriteByte(' ')
		}
		from := sb.Len()
		p.writeTokenSource(&sb, tok)
		offsets = append(offsets, from, sb.Len())
	}
	return sb.String(), offsets
}

func (r *routineParser) finish(s *ast.ProcedureStatement, start int) {
	end := r.currentPos
	s.StmtSpan = ast.StmtSpan{Pos: r.tokens[start].Start, End: r.tokens[end-1].End}
	if r.offsets == nil {
		s.Text = r.renderTokenRange(start, end)
	} else {
		s.Text = r.text[r.offsets[2*(start-r.base)]:r.offsets[2*(end-r.base)-1]]
	}
}

// sql keeps a failed statement local to its range. In particular, it
// cannot consume a separator, a sibling or an enclosing END.
func (r *routineParser) sql(end int) ast.Statement {
	start := r.currentPos
	if stmt, ok := r.decodeStatementTo(end); ok {
		return stmt
	}
	return r.verbatimLeaf(start, end)
}

func (r *routineParser) simpleEnd() int {
	i := r.currentPos
	for i < r.viewEndIndex() && r.tokens[i].Token.Type != models.TokenTypeSemicolon {
		i++
	}
	return i
}

func (r *routineParser) operand(s *ast.ProcedureStatement) bool {
	e, ok := r.decodeExpression()
	if ok {
		s.Exprs = append(s.Exprs, e)
	}
	return ok
}

func (r *routineParser) name() string {
	if !r.isNamePartAt(r.currentPos) {
		return ""
	}
	name := r.currentToken.Token.Value
	r.advance()
	return name
}

// simple decodes a procedural leaf within its own statement view.
// A malformed operand never invalidates the surrounding block.
func (r *routineParser) simple(kind string, end int, decode func(*ast.ProcedureStatement) bool) ast.Statement {
	start := r.currentPos
	view := r.enterTokenView(end)
	s := &ast.ProcedureStatement{Kind: kind}
	ok := decode(s) && r.currentPos == end
	r.leaveTokenView(&view)
	if !ok {
		r.releaseStatements([]ast.Statement{s})
		return r.verbatimLeaf(start, end)
	}
	r.finish(s, start)
	return s
}

// compound owns the recursion budget and any partial tree. The dialect
// supplies the grammar and a non-recursive way to skip a deep subtree.
func (r *routineParser) compound(start int, kind, label string, decode func(*ast.ProcedureStatement) bool, skip func(int, string) ast.Statement) ast.Statement {
	err := r.enterRecursion()
	defer r.leaveRecursion()
	if err != nil {
		return skip(start, label)
	}
	if r.offsets == nil {
		r.base = start
		r.text, r.offsets = r.renderIndexed(start, r.viewEndIndex(), make([]int, 0, 2*(r.viewEndIndex()-start)))
	}
	s := &ast.ProcedureStatement{Kind: kind, Label: label}
	if !decode(s) {
		r.releaseStatements([]ast.Statement{s})
		return nil
	}
	r.finish(s, start)
	return s
}

// statementList consumes each statement once, leaving the branch delimiter
// to the enclosing construct, which validates the expected closing word.
func (r *routineParser) statementList(s *ast.ProcedureStatement, part ast.ProcedurePart, next func() ast.Statement, stops ...string) bool {
	s.Parts = append(s.Parts, part)
	dst := &s.Parts[len(s.Parts)-1]
	for !r.atEnd() {
		if slices.Contains(stops, r.wordAt(0)) {
			return true
		}
		stmt := next()
		if stmt == nil {
			return false
		}
		dst.Statements = append(dst.Statements, stmt)
		if !r.matchType(models.TokenTypeSemicolon) {
			return false
		}
	}
	return false
}
