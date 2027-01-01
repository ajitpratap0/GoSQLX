// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// sharedPivotColumns uses PivotColumn so both a tuple key and the matching
// value tuples (and their aliases) remain accessible to the tree walker.
func (p *Parser) sharedPivotColumns(clause *ast.PivotClause) error {
	p.marks |= markSourceForms
	var key ast.Expression
	width := 1
	if p.isType(models.TokenTypeLParen) {
		pos := p.currentLocation()
		p.advance()
		first := p.parseIdent()
		if first == nil {
			return p.expectedError("column in PIVOT FOR list")
		}
		key = &ast.ParenthesizedExpression{Expr: first, Pos: pos}
		if p.isType(models.TokenTypeComma) {
			tuple := ast.GetTupleExpression()
			p.noteExprDraw(tuple)
			tuple.Expressions = append(tuple.Expressions, first)
			for p.isType(models.TokenTypeComma) {
				p.advance()
				col := p.parseIdent()
				if col == nil {
					return p.expectedError("column in PIVOT FOR list")
				}
				tuple.Expressions = append(tuple.Expressions, col)
			}
			width = len(tuple.Expressions)
			key = tuple
		}
		if !p.isType(models.TokenTypeRParen) {
			return p.expectedError(") after PIVOT FOR list")
		}
		p.advance()
	} else {
		if !p.isIdentifier() {
			return p.expectedError("qualified column in PIVOT")
		}
		expr, err := p.parseIdentifierPrimary()
		if err != nil {
			return err
		}
		id, ok := expr.(*ast.Identifier)
		if !ok || id.Table == "" || id.Name == "*" {
			return p.expectedError("qualified column in PIVOT")
		}
		key = id
	}
	if !p.isType(models.TokenTypeIn) {
		return p.expectedError("IN in PIVOT clause")
	}
	p.advance()
	if !p.isType(models.TokenTypeLParen) {
		return p.expectedError("( after IN in PIVOT")
	}
	p.advance()
	clause.Columns = []ast.PivotColumn{{Column: key}}
	if p.IsSnowflake() || clause.XML {
		if handled, err := p.parsePivotInSpecial(clause); handled || err != nil {
			return err
		}
	}
	for {
		item, err := p.parseExpression()
		if err != nil {
			return err
		}
		n := 1
		if tuple, ok := item.(*ast.TupleExpression); ok {
			n = len(tuple.Expressions)
		}
		if n != width {
			return p.expectedError("one value for each PIVOT column")
		}
		as := p.isType(models.TokenTypeAs)
		if as {
			p.advance()
		}
		if p.isIdentifier() || as && p.isNonReservedKeyword() {
			item = &ast.AliasedExpression{Expr: item, Alias: p.currentToken.Token.Value, AliasQuote: p.currentNameQuote(), AliasBare: !as}
			p.advance()
		} else if as {
			return p.expectedError("alias after AS")
		}
		clause.Columns[0].InValues = append(clause.Columns[0].InValues, item)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance()
	}
	if !p.isType(models.TokenTypeRParen) {
		return p.expectedError(") after PIVOT IN list")
	}
	p.advance()
	if err := p.parsePivotDefault(clause); err != nil {
		return err
	}
	if !p.isType(models.TokenTypeRParen) {
		return p.expectedError(") after PIVOT")
	}
	p.advance()
	return nil
}

// An Oracle pivot after ON applies to the joined relation, not its right table.
func (p *Parser) pivotJoinedTable(tables []ast.TableReference, joins []ast.JoinClause) ([]ast.TableReference, []ast.JoinClause, error) {
	p.marks |= markSourceForms
	g := &ast.JoinGroup{Tables: tables, Joins: joins, Unwrapped: true}
	ref := ast.TableReference{Modifiers: &ast.TableModifiers{Group: g}}
	if err := p.parsePivotSuffix(&ref); err != nil {
		return nil, nil, err
	}
	return p.parseTableListAndJoins(&ref, nil, nil, false)
}

func (p *Parser) pivotParenthesizedJoin(first ast.TableReference, joins []ast.JoinClause) (ast.TableReference, []ast.JoinClause, error) {
	p.marks |= markSourceForms
	g := &ast.JoinGroup{Tables: []ast.TableReference{first}, Joins: joins}
	ref := ast.TableReference{Modifiers: &ast.TableModifiers{Group: g}}
	err := p.parsePivotSuffix(&ref)
	return ref, nil, err
}
