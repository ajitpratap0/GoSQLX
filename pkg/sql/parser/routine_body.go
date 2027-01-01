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
	if view.prevEnd == 0 {
		r.useRendering(start, u.Text)
	}
	b := p.newRoutineBody()
	if decode(&r, b) && p.currentPos == end {
		u.Body = b
	} else {
		p.releaseStatements([]ast.Statement{&ast.UtilityStatement{Body: b}})
	}
}

// newRoutineBody returns an empty body. Nearly every PostgreSQL body needs
// its details, so there both come from one allocation.
func (p *Parser) newRoutineBody() *ast.RoutineBody {
	if d := p.Dialect(); d != "postgresql" && d != "redshift" {
		return &ast.RoutineBody{}
	}
	both := &struct {
		body    ast.RoutineBody
		details ast.RoutineDetails
	}{}
	both.body.Details = &both.details
	return &both.body
}

// hasIndexedBody reports whether the verbatim statement at token index start
// may get a body whose statements take their text from the statement's own.
func (p *Parser) hasIndexedBody(kind string, start int) bool {
	return p.viewEnd == 0 && !p.legacyShapes && p.names == namesEngine &&
		(p.isMySQLFamily() && mysqlBodyKind(kind) || p.oracleRoutineAt(kind, start))
}

// useRendering takes the offsets consumeUtilityText recorded for the outer
// statement, if text is that rendering. No later one replaces them while the
// body is decoded, because hasIndexedBody is false inside its token view.
func (r *routineParser) useRendering(start int, text string) {
	if n := r.tsqlNest; n != nil && !n.active && n.base == start && len(n.offs) != 0 && n.text != "" && n.text == text {
		r.base, r.text, r.offsets = start, text, n.offs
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

// statementTo decodes the SQL statement ending at end. A body statement also
// starts after BEGIN, THEN, ELSE, LOOP or a label, where the parser takes a
// word such as COMMIT or CALL for a statement only when told so.
func (r *routineParser) statementTo(end int) (ast.Statement, bool) {
	return r.statementInView(end, true)
}

// sql keeps a failed statement local to its range. In particular, it
// cannot consume a separator, a sibling or an enclosing END.
func (r *routineParser) sql(end int) ast.Statement {
	start := r.currentPos
	if stmt, ok := r.statementTo(end); ok {
		return stmt
	}
	return r.verbatimLeaf(start, end)
}

// verbatimLeaf keeps the range as written. Unlike a statement kept in a form
// the parser knows (COMMIT, GRANT, ...), it was not checked.
func (r *routineParser) verbatimLeaf(start, end int) *ast.UtilityStatement {
	leaf := r.Parser.verbatimLeaf(start, end)
	leaf.Unchecked = true
	return leaf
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
	// Most leaves have one operand: it shares the node's allocation.
	node := &struct {
		ast.ProcedureStatement
		expr [1]ast.Expression
	}{}
	s := &node.ProcedureStatement
	s.Kind, s.Exprs = kind, node.expr[:0]
	ok := decode(s) && r.currentPos == end
	r.leaveTokenView(&view)
	if len(s.Exprs) == 0 {
		s.Exprs = nil
	}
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
	// Most compounds have one branch: it shares the node's allocation.
	node := &struct {
		ast.ProcedureStatement
		part [1]ast.ProcedurePart
	}{}
	s := &node.ProcedureStatement
	s.Kind, s.Label, s.Parts = kind, label, node.part[:0]
	if !decode(s) {
		r.releaseStatements([]ast.Statement{s})
		return nil
	}
	if len(s.Parts) == 0 {
		s.Parts = nil
	}
	r.finish(s, start)
	return s
}

// statementList consumes each statement once, leaving the branch delimiter
// to the enclosing construct, which validates the expected closing word.
func (r *routineParser) statementList(s *ast.ProcedureStatement, part ast.ProcedurePart, next func() ast.Statement, stops ...string) bool {
	// The statements are collected on the stack the T-SQL bodies use, then
	// copied out once at their final length.
	n := r.nestState()
	mark := len(n.bodies)
	n.bodies = append(n.bodies, part.Statements...)
	ok := r.stackStatements(n, next, stops)
	part.Statements = n.bodyFrom(mark)
	n.popBodies(mark)
	s.Parts = append(s.Parts, part)
	return ok
}

// stackStatements is the loop of statementList.
func (r *routineParser) stackStatements(n *tsqlNestState, next func() ast.Statement, stops []string) bool {
	for !r.atEnd() {
		if slices.Contains(stops, r.wordAt(0)) {
			return true
		}
		stmt := next()
		if stmt == nil {
			return false
		}
		n.bodies = append(n.bodies, stmt)
		if !r.matchType(models.TokenTypeSemicolon) {
			return false
		}
	}
	return false
}
