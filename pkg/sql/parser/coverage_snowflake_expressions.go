// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) parseCoverageQuantifiedLike(left ast.Expression, operator string, not bool, pos models.Location) (ast.Expression, int, error) {
	quantifier := strings.ToUpper(p.currentToken.Token.Value)
	p.advance()
	// BigQuery also accepts an array via UNNEST.
	if !p.isType(models.TokenTypeLParen) && !p.isBigQueryUnnest() {
		return nil, suffixNone, p.expectedError("( after " + quantifier)
	}
	patterns, err := p.parsePrimaryExpression()
	if err != nil {
		return nil, suffixNone, err
	}
	result := &ast.BinaryExpression{
		Left: left, Operator: strings.ToUpper(operator) + " " + quantifier,
		Right: patterns, Not: not, NotInline: not, Pos: pos,
	}
	if p.dialectTyped == dialect.Snowflake {
		escape, err := p.parseEscapeClause()
		if err != nil {
			return nil, suffixNone, err
		}
		if escape != nil {
			result.EnsureExtras().Escape = escape
		}
	}
	return result, suffixPredicate, nil
}

// parseCoverageNthValueFrom is reached only at FROM following a call of
// the length of NTH_VALUE. FROM with a table name belongs to SELECT.
func (p *Parser) parseCoverageNthValueFrom(call *ast.FunctionCall) (*ast.FunctionCall, error) {
	if !equalsUpper(call.Name, "NTH_VALUE") || !p.dialectTyped.SupportsNthValueFrom() {
		return call, nil
	}
	var origin ast.NthValueOrigin
	switch p.peekTypeAt(1) {
	case models.TokenTypeFirst:
		origin = ast.NthValueFromFirst
	case models.TokenTypeLast:
		origin = ast.NthValueFromLast
	default:
		return call, nil
	}
	if len(call.Arguments) != 2 || call.Distinct || len(call.OrderBy) != 0 {
		return nil, p.expectedError("two NTH_VALUE arguments before FROM FIRST or LAST")
	}
	p.advance()
	p.advance()
	if p.acceptWords("IGNORE", "NULLS") {
		call.NullTreatment = "IGNORE NULLS"
	} else if p.acceptWords("RESPECT", "NULLS") {
		call.NullTreatment = "RESPECT NULLS"
	}
	if !p.matchType(models.TokenTypeOver) {
		return nil, p.expectedError("OVER after NTH_VALUE")
	}
	var err error
	call.Over, err = p.parseWindowSpec()
	if err != nil {
		return nil, err
	}
	call.EnsureExtras().NthValueFrom = origin
	return call, nil
}

func (p *Parser) parseCoverageChangesEnd(head *ast.TimeTravelClause) error {
	if head.Kind != "CHANGES" || len(head.Chained) != 1 {
		return p.expectedError("CHANGES AT or BEFORE before END")
	}
	switch head.Chained[0].Kind {
	case "AT", "BEFORE":
	default:
		return p.expectedError("AT or BEFORE before END")
	}
	pos := p.currentLocation()
	p.advance() // END
	if !p.matchType(models.TokenTypeLParen) {
		return p.expectedError("( after END")
	}
	key := p.wordAt(0)
	if key != "TIMESTAMP" && key != "OFFSET" && key != "STATEMENT" {
		return p.expectedError("TIMESTAMP, OFFSET or STATEMENT in END")
	}
	p.advance()
	if !p.matchType(models.TokenTypeRArrow) {
		return p.expectedError("=> after " + key)
	}
	value, err := p.parseExpression()
	if err != nil {
		return err
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after END argument")
	}
	head.Chained = append(head.Chained, &ast.TimeTravelClause{
		Kind: "END", Named: map[string]ast.Expression{key: value}, Pos: pos,
	})
	return nil
}
