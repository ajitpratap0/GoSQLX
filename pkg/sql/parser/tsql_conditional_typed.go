// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

// tsqlTypedCondition parses only the legacy condition range. Its result may
// enrich the AST, but cannot affect the cursor, state, cancellation observation
// points, or errors of the legacy end finder. The body is reused from that
// finder, in its original token view, rather than reparsed behind an EOF.
func (p *Parser) tsqlTypedCondition(start, end int) (ast.Expression, bool) {
	saved, cursor := p.snapshotState(), p.currentPos
	ctx, unbalanced, blockWork := p.ctx, p.tsqlUnbalanced, p.openBlockWork
	// Main never parsed conditions. Keep its cancellation checks in the body
	// parses and statement loops, including the errors swallowed by tsqlBodyEnd.
	p.ctx = nil
	restore := p.limitTokenView(end)
	p.seek(start)
	mark := p.exprDrawMark()
	condition, err := p.parseExpression()
	complete := err == nil && condition != nil && p.currentPos == end
	restore()
	p.restoreState(saved)
	p.ctx, p.tsqlUnbalanced, p.openBlockWork = ctx, unbalanced, blockWork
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
