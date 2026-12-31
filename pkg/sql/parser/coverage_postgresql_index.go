// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) postgresIndexClassDetailsAhead() bool {
	return p.currentToken.Token.Quote != 0 || p.peekTypeAt(1) == models.TokenTypeLParen || p.peekTypeAt(1) == models.TokenTypePeriod
}

func (p *Parser) parsePostgresIndexClass(allowParameters bool) (*ast.IndexOperatorClass, error) {
	start, noted := p.currentPos, p.hasLostDelimiter
	name, quote, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return nil, p.qualifiedNameError(err, "operator class name")
	}
	p.markPostgreSQLForm()
	class := &ast.IndexOperatorClass{Name: name, Quote: quote}
	if p.hasLostDelimiter != noted {
		class.Dots = p.recoverNameDots(start)
	}
	if allowParameters && p.isType(models.TokenTypeLParen) {
		class.Parameters, err = p.parseOptionList()
	}
	return class, err
}

func (p *Parser) postgresIndexKey(expr ast.Expression) (ast.Expression, error) {
	class, err := p.parsePostgresIndexClass(false)
	if err != nil {
		return nil, err
	}
	return &ast.IndexKeyExpression{Expr: expr, OperatorClass: class}, nil
}
