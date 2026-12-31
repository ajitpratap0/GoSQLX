// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// sharedNamePosition distinguishes a complete select item from the start
// of SELECT ALL expr, TOP n or INTERVAL n unit.
func (p *Parser) sharedNamePosition() bool {
	switch p.peekTypeAt(1) {
	case models.TokenTypeComma, models.TokenTypeFrom, models.TokenTypeAs, models.TokenTypeEOF, models.TokenTypeRParen,
		models.TokenTypeSemicolon, models.TokenTypePeriod, models.TokenTypeWhere, models.TokenTypeOrder, models.TokenTypeGroup,
		models.TokenTypeLimit, models.TokenTypeEq, models.TokenTypeIs:
		return true
	}
	return false
}

// sharedOperandName runs only where an operand is required. Keep infix
// operators, window clauses, star modifiers and row limits on their usual
// paths. ARRAY with brackets or a query remains a constructor.
func (p *Parser) sharedOperandName() bool {
	d := p.dialectTyped
	switch p.currentToken.Token.Type {
	case models.TokenTypeInterval:
		if d != dialect.ClickHouse {
			return false
		}
		switch p.peekTypeAt(1) {
		case models.TokenTypePlus, models.TokenTypeMinus:
			// INTERVAL -1 DAY vs. interval - 1 in a select list.
			return p.peekTypeAt(3) == models.TokenTypeFrom || p.peekTypeAt(3) == models.TokenTypeComma || p.peekTypeAt(3) == models.TokenTypeEOF
		}
		return p.sharedNamePosition()
	case models.TokenTypeArray:
		return (d == dialect.ClickHouse || d == dialect.Redshift) && p.nextIsLParen() && !p.isSubqueryStartType(p.peekTypeAt(2))
	case models.TokenTypeAnd, models.TokenTypeOr:
		return d == dialect.ClickHouse && p.nextIsLParen()
	case models.TokenTypeNot:
		return d == dialect.ClickHouse && p.nextIsLParen() && p.nextAdjacent(1)
	case models.TokenTypeLike:
		return (d == dialect.Snowflake || d == dialect.SQLite) && p.nextIsLParen()
	case models.TokenTypeILike:
		return d == dialect.Snowflake && p.nextIsLParen()
	case models.TokenTypeTies:
		// WITH TIES is a limit modifier. WITH ties AS ... may still
		// start a scalar common table expression.
		if p.currentPos > 0 && p.tokens[p.currentPos-1].Token.Type == models.TokenTypeWith && p.peekTypeAt(1) != models.TokenTypeAs {
			return false
		}
	case models.TokenTypeOffset:
		// The first word of [OFFSET(n)] is a subscript operator.
		if d == dialect.BigQuery && p.currentPos > 0 && p.tokens[p.currentPos-1].Token.Type == models.TokenTypeLBracket && p.peekTypeAt(1) == models.TokenTypeRBracket {
			return false
		}
	}
	return p.sharedColumnWord() && !p.nextIsLParen()
}

func (p *Parser) sharedColumnWord() bool {
	d := p.dialectTyped
	switch p.currentToken.Token.Type {
	case models.TokenTypeOffset, models.TokenTypeValues:
		return d == dialect.ClickHouse || d == dialect.BigQuery
	case models.TokenTypeAll, models.TokenTypeTies:
		return d == dialect.ClickHouse
	case models.TokenTypeSome:
		return d == dialect.SQLite
	case models.TokenTypeOver:
		return d == dialect.SQLite || d == dialect.Oracle
	case models.TokenTypeExclude, models.TokenTypeRename:
		return d == dialect.Snowflake
	case models.TokenTypeKeyword:
		return d == dialect.Snowflake && p.isUnquotedWord("RENAME")
	}
	return false
}

// A keyword in function position must stay bare: "LIKE" and "array"
// can name different, user-defined functions.
func (p *Parser) parseSharedName() (ast.Expression, error) {
	if !p.nextIsLParen() {
		// Record a reserved word written bare as a column, as for aliases.
		// ORDER BY ALL also uses Identifier but is a keyword, not a column.
		quote := p.aliasNameQuote()
		expr, err := p.parseIdentifierPrimary()
		if id, ok := expr.(*ast.Identifier); ok && id.Table == "" {
			id.Quotes = quote
		}
		return expr, err
	}
	call, err := p.parseBigQueryBareCall()
	if err == nil && p.isType(models.TokenTypeLBracket) && p.dialectTyped != dialect.SQLite {
		return p.parseArrayAccessExpression(call)
	}
	return call, err
}
