// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// pushSelectColumns enables prefixes only in a T-SQL projection or
// an Oracle RETURNING list. OUTPUT and nested predicates are unaffected.
func (p *Parser) startsPrefixItem() bool {
	if p.dialectTyped == dialect.Oracle {
		return p.startsReturningImage()
	}
	if p.peekTypeAt(1) != models.TokenTypeEq {
		return false
	}
	if p.isType(models.TokenTypePlaceholder) {
		v := p.currentToken.Token.Value
		return len(v) > 1 && v[0] == '@' && v[1] != '@'
	}
	return p.isIdentifier() || p.isNonReservedKeyword()
}

func (p *Parser) parsePrefixItem() (ast.Expression, error) {
	if p.dialectTyped == dialect.Oracle {
		return p.parseReturningImage()
	}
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

func (p *Parser) oracleConcat() bool {
	return p.isType(models.TokenTypeStringConcat) && p.dialectTyped == dialect.Oracle
}

func (p *Parser) sqliteConcatStart() bool {
	return p.dialectTyped == dialect.SQLite && (p.isType(models.TokenTypeCollate) || p.isType(models.TokenTypeStringConcat) || p.isJSONOperator())
}

// SQLite reads ||, -> and ->> left to right, above multiplication.
// COLLATE is a postfix operator on either operand at the next tighter level.
func (p *Parser) parseSQLiteConcat(left ast.Expression) (ast.Expression, error) {
	var err error
	if p.isType(models.TokenTypeCollate) {
		if left, err = p.parsePostfixOperators(left); err != nil {
			return nil, err
		}
	}
	for p.isType(models.TokenTypeStringConcat) || p.isJSONOperator() {
		op, pos := p.currentToken.Token.Value, p.currentLocation()
		p.advance()
		right, err := p.parsePrimaryWithCasts()
		if err != nil {
			return nil, err
		}
		if p.isType(models.TokenTypeCollate) {
			if right, err = p.parsePostfixOperators(right); err != nil {
				return nil, err
			}
		}
		left = &ast.BinaryExpression{Left: left, Operator: op, Right: right, Pos: pos}
	}
	return left, nil
}

// In PostgreSQL the zone operand includes COLLATE but stops before the
// next AT TIME ZONE, so chained conversions remain left associative.
func (p *Parser) parseZoneOperand() (ast.Expression, error) {
	zone, err := p.parsePrimaryWithCasts()
	for err == nil && p.isType(models.TokenTypeCollate) && p.dialectTyped == dialect.PostgreSQL {
		zone, err = p.parseCollateSuffix(zone)
	}
	return zone, err
}

// Snowflake path access binds inside both a cast and a prefix sign.
func (p *Parser) parseVariantOperand(root ast.Expression) (ast.Expression, error) {
	path, err := p.parseSnowflakeVariantPath(root)
	if err != nil {
		return nil, err
	}
	return p.parsePostfixCasts(path)
}

func (p *Parser) parseFunctionCall(funcName string) (*ast.FunctionCall, error) {
	return p.parseFunctionCallArgs(funcName, false)
}

// In a DuckDB table function only, name = expression is an option.
// The caller passes the context just to this call, never to nested calls.
func (p *Parser) startsTableOption() bool {
	return p.peekTypeAt(1) == models.TokenTypeEq && p.isWordToken()
}
