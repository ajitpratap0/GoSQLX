// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// In SQLite COLLATE binds tighter than -> and ->>, which share the precedence
// of ||. All three binary operators associate to the left.
func (p *Parser) sqliteJSONTail(left ast.Expression) (ast.Expression, error) {
	var err error
	if left, err = p.sqliteCollations(left); err != nil {
		return nil, err
	}
	for {
		switch p.currentToken.Token.Type {
		case models.TokenTypeArrow, models.TokenTypeLongArrow, models.TokenTypeStringConcat:
			pos, op := p.currentLocation(), p.currentToken.Token.Value
			p.advance()
			right, err := p.parsePrimaryWithCasts()
			if err != nil {
				return nil, err
			}
			if right, err = p.sqliteCollations(right); err != nil {
				return nil, err
			}
			left = &ast.BinaryExpression{Left: left, Operator: op, Right: right, Pos: pos}
		default:
			return p.parsePostfixOperators(left)
		}
	}
}

func (p *Parser) sqliteCollations(expr ast.Expression) (ast.Expression, error) {
	for p.isType(models.TokenTypeCollate) {
		var err error
		if expr, err = p.parseCollateSuffix(expr); err != nil {
			return nil, err
		}
	}
	return expr, nil
}

func (p *Parser) sqliteConflictDirection(expr ast.Expression) *ast.ConflictIndexTerm {
	term := &ast.ConflictIndexTerm{Expr: expr, Descending: p.isType(models.TokenTypeDesc)}
	p.advance()
	return term
}
