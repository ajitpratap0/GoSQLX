// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strconv"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) postgresIntervalField() ast.IntervalField {
	switch p.wordAt(0) {
	case "YEAR":
		return ast.IntervalYear
	case "MONTH":
		return ast.IntervalMonth
	case "DAY":
		return ast.IntervalDay
	case "HOUR":
		return ast.IntervalHour
	case "MINUTE":
		return ast.IntervalMinute
	case "SECOND":
		return ast.IntervalSecond
	}
	return ast.IntervalNoField
}

func (p *Parser) postgresIntervalTypeModifier() (ast.IntervalTypeModifier, error) {
	from := p.postgresIntervalField()
	m := ast.IntervalTypeModifier{From: from}
	if from == ast.IntervalNoField {
		return m, nil
	}
	p.advance()
	if p.isWord("TO") {
		p.advance()
		m.To = p.postgresIntervalField()
		switch {
		case from == ast.IntervalYear && m.To == ast.IntervalMonth:
		case from >= ast.IntervalDay && m.To > from:
		default:
			return m, p.expectedError("valid end field for INTERVAL " + from.String())
		}
		p.advance()
	}
	if (m.From == ast.IntervalSecond || m.To == ast.IntervalSecond) && p.matchType(models.TokenTypeLParen) {
		precision := p.currentToken.Token.Value
		value, err := strconv.ParseUint(precision, 10, 31)
		if !p.isType(models.TokenTypeNumber) || err != nil || value > 6 {
			return m, p.expectedError("interval precision from 0 to 6")
		}
		p.markPostgreSQLForm()
		m.Precision = precision
		p.advance()
		if !p.matchType(models.TokenTypeRParen) {
			return m, p.expectedError(")")
		}
	}
	return m, nil
}

func (p *Parser) postgresQuotedInterval(value string) (ast.Expression, error) {
	m, err := p.postgresIntervalTypeModifier()
	if err != nil {
		return nil, err
	}
	return &ast.IntervalExpression{Value: value, Qualifier: m.Fields(), Precision: m.Precision}, nil
}

func (p *Parser) postgresIntervalCast() (*ast.IntervalTypeModifier, error) {
	m, err := p.postgresIntervalTypeModifier()
	if err != nil || m.From == ast.IntervalNoField {
		return nil, err
	}
	p.markPostgreSQLForm()
	return &m, nil
}

func (p *Parser) parsePostgresCollationFor() (ast.Expression, error) {
	pos := p.currentLocation()
	p.advance() // COLLATION
	p.advance() // FOR
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after COLLATION FOR")
	}
	expr, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after COLLATION FOR expression")
	}
	p.markPostgreSQLForm()
	return &ast.CollationForExpression{Expr: expr, Pos: pos}, nil
}
