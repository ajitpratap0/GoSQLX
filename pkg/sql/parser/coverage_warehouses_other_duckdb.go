// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) duckDBViewOptions(stmt *ast.CreateViewStatement) error {
	p.advance() // WITH
	if !p.isType(models.TokenTypeLParen) {
		return p.expectedError("( after WITH")
	}
	params, err := p.parseOptionList()
	if err != nil {
		return err
	}
	opt := ast.TableOption{Name: "WITH", Form: ast.TableOptionList, Sub: params}
	if !ast.OptionRenderable(&opt) {
		return p.expectedError("view options")
	}
	stmt.Options = append(stmt.Options, opt)
	return nil
}

func (p *Parser) duckDBAggregateOrderAll() ([]ast.OrderByExpression, error) {
	item := ast.OrderByExpression{Expression: &ast.OrderByAll{}, Ascending: true}
	p.advance() // ALL
	switch p.currentToken.Token.Type {
	case models.TokenTypeAsc:
		item.ExplicitAsc = true
		p.advance()
	case models.TokenTypeDesc:
		item.Ascending = false
		p.advance()
	}
	var err error
	if item.NullsFirst, err = p.parseNullsClause(); err != nil {
		return nil, err
	}
	return []ast.OrderByExpression{item}, nil
}
