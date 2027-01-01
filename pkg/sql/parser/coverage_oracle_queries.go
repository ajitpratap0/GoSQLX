// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) coverageOracleDatetimeDifferenceAhead() bool {
	if n := p.peekTypeAt(1); n != models.TokenTypeTo && n != models.TokenTypeLParen {
		return false
	}
	word := p.wordAt(0)
	return word == "DAY" || word == "YEAR"
}

func (p *Parser) parseCoverageOracleDatetimeDifference(expr ast.Expression, pos models.Location) (ast.Expression, error) {
	diff, ok := expr.(*ast.BinaryExpression)
	if !ok || diff.Operator != "-" {
		return nil, p.expectedError("a parenthesized datetime subtraction before the interval qualifier")
	}
	node := &ast.DatetimeDifference{Difference: expr, Pos: pos, YearToMonth: p.wordAt(0) == "YEAR"}
	p.advance() // DAY or YEAR
	var err error
	if node.LeadingPrecision, err = p.parseCoverageOraclePrecision(); err != nil {
		return nil, err
	}
	if node.YearToMonth {
		if !p.takeWords("TO", "MONTH") {
			return nil, p.expectedError("TO MONTH after YEAR")
		}
		return node, nil
	}
	if !p.takeWords("TO", "SECOND") {
		return nil, p.expectedError("TO SECOND after DAY")
	}
	node.FractionalPrecision, err = p.parseCoverageOraclePrecision()
	return node, err
}

func (p *Parser) parseCoverageOraclePrecision() (string, error) {
	if !p.matchType(models.TokenTypeLParen) {
		return "", nil
	}
	if n, ok := p.isPlainIntToken(); !ok || n > 9 {
		return "", p.expectedError("interval precision from 0 to 9")
	}
	precision := p.currentToken.Token.Value
	p.advance()
	if !p.matchType(models.TokenTypeRParen) {
		return "", p.expectedError(") after interval precision")
	}
	return precision, nil
}

func (p *Parser) parseCoverageOracleTableSubquery(ref *ast.TableReference) error {
	p.advance() // (
	pos := p.currentLocation()
	query, err := p.parseDerivedTableQuery()
	if err != nil {
		return err
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after TABLE subquery")
	}
	ref.TableFunc = &ast.FunctionCall{
		Name:      ref.Name,
		Arguments: []ast.Expression{&ast.SubqueryExpression{Subquery: query, Pos: pos, Bare: true}},
		Extras:    &ast.FunctionExtras{BareName: true},
	}
	return nil
}

func (p *Parser) coverageNthValueFromAhead(name string) bool {
	if !equalsUpper(name, "NTH_VALUE") {
		return false
	}
	next := p.peekTypeAt(1)
	return (next == models.TokenTypeFirst || next == models.TokenTypeLast) &&
		(p.peekTypeAt(2) == models.TokenTypeOver || p.peekTypeAt(3) == models.TokenTypeNulls)
}

func (p *Parser) parseCoverageNthValueFrom(call *ast.FunctionCall) error {
	last := p.peekTypeAt(1) == models.TokenTypeLast
	if !p.dialectTyped.SupportsNthValueOrigin(last) {
		return p.expectedError("NTH_VALUE direction supported by the dialect")
	}
	if len(call.Arguments) != 2 {
		return p.expectedError("two NTH_VALUE arguments before FROM")
	}
	p.advance() // FROM
	p.advance() // FIRST or LAST
	origin := ast.NthValueFirst
	if last {
		origin = ast.NthValueLast
	}
	call.EnsureExtras().NthValueFrom = origin
	if p.peekTypeAt(1) == models.TokenTypeNulls {
		if p.wordAt(0) == "IGNORE" && !p.Capabilities().SupportsWindowIgnoreNulls {
			return p.expectedError("RESPECT NULLS after FROM FIRST")
		}
		if p.peekTypeAt(2) != models.TokenTypeOver {
			return p.expectedError("OVER after NTH_VALUE null treatment")
		}
	}
	return nil
}
