// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// Only the start of a SELECT item can introduce a T-SQL prefix alias
// or variable assignment. In particular, leave OUTPUT and predicates alone.
func (p *Parser) startsSelectEquals() bool {
	return p.dialectTyped == dialect.SQLServer && p.peekTypeAt(1) == models.TokenTypeEq && p.selectEqualsTarget()
}

func (p *Parser) selectEqualsTarget() bool {
	if p.isType(models.TokenTypePlaceholder) {
		v := p.currentToken.Token.Value
		return len(v) > 1 && v[0] == '@' && v[1] != '@'
	}
	return p.isIdentifier() || p.isNonReservedKeyword()
}

func (p *Parser) parseSelectEquals() (ast.Expression, error) {
	name, quote, pos := p.currentToken.Token.Value, p.aliasNameQuote(), p.currentLocation()
	variable := p.isType(models.TokenTypePlaceholder)
	p.advance()
	p.advance()
	value, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	if variable {
		return &ast.AssignmentExpression{Target: ast.NewPlaceholder(name, pos), Value: value, SelectEquals: true, Pos: pos}, nil
	}
	return &ast.AliasedExpression{Alias: name, AliasQuote: quote, Expr: value, AliasEquals: true}, nil
}
