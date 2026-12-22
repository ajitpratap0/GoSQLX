// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

// tsqlTypedCondition parses only the legacy condition range. Its result may
// enrich the AST, but cannot affect the cursor, state or errors of the legacy
// end finder. The body is reused from that finder, in its original token view,
// rather than reparsed behind an EOF. A cancelled context fails the condition;
// parseTSQLConditional then returns the context's error.
func (p *Parser) tsqlTypedCondition(start, end int) (ast.Expression, bool) {
	saved, cursor := p.snapshotState(), p.currentPos
	unbalanced, blockWork := p.tsqlUnbalanced, p.openBlockWork
	view := p.enterTokenView(end)
	p.seek(start)
	mark := p.exprDrawMark()
	condition, err := p.parseExpression()
	complete := err == nil && condition != nil && p.currentPos == end
	p.leaveTokenView(&view)
	p.restoreState(saved)
	p.tsqlUnbalanced, p.openBlockWork = unbalanced, blockWork
	p.seek(cursor)
	if !complete {
		// A failed parseExpression has returned what it drew; a condition
		// that parsed but stops short of the body is dropped here the same
		// way, so each pooled node it drew is released exactly once.
		p.releaseDroppedDraws(mark)
		return nil, false
	}
	return condition, true
}

// recordTSQLSource records how a top-level T-SQL control-flow statement
// renders as parsed, so that ast.CurrentSourceText can tell when its Text no
// longer describes it. The statements inside it are part of its rendering.
func recordTSQLSource(stmt ast.Statement) {
	switch s := stmt.(type) {
	case *ast.BlockStatement:
		ast.SetSourceText(s, s.Text)
	case *ast.TryCatchStatement:
		ast.SetSourceText(s, s.Text)
	case *ast.IfStatement:
		ast.SetSourceText(s, s.Text)
	case *ast.WhileStatement:
		ast.SetSourceText(s, s.Text)
	}
}
