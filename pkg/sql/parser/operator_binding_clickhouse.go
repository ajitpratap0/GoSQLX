// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Keep the established single-name d.1 representation. A chain cannot
// be represented as a qualified name: each dot is a separate selection.
func (p *Parser) tupleChainAhead() bool {
	return (strings.Contains(p.peekAt(1).Token.Value, ".") || p.peekTypeAt(2) == models.TokenTypePeriod) && p.isTupleElementAccess()
}

func (p *Parser) parseClickHouseValueAccess(base ast.Expression) (ast.Expression, error) {
	if p.peekTypeAt(1) == models.TokenTypeNumber {
		return p.parseTupleFields(base, true)
	}
	return p.parseClickHouseJSONAccess(base)
}

func (p *Parser) tupleAccessBase(e ast.Expression) bool {
	_, array := e.(*ast.ArraySubscriptExpression)
	return array || isCallResult(e, false)
}

// The lexer emits one number for the 1.2 in p.1.2. Each component
// selects one tuple field, with its own dot position in the source.
func (p *Parser) parseTupleFields(base ast.Expression, bare bool) (ast.Expression, error) {
	fields := 0
	for {
		pos := p.currentLocation()
		p.advance()
		for field := range strings.SplitSeq(p.currentToken.Token.Value, ".") {
			if err := p.countField(&fields); err != nil {
				return nil, err
			}
			base = &ast.FieldAccessExpression{Expr: base, Field: field, Bare: bare, Pos: pos}
			pos = p.currentLocation()
			pos.Column += len(field)
		}
		p.advance()
		if !p.isType(models.TokenTypePeriod) || !p.isTupleElementAccess() {
			return base, nil
		}
	}
}
