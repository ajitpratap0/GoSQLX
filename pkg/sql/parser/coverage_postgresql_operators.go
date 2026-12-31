// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// postgresPrefixExpression reads a prefix operator from PostgreSQL's
// "any other operator" precedence level, plus explicit OPERATOR(...).
func (p *Parser) postgresPrefixExpression() (ast.Expression, bool, error) {
	t := p.currentToken.Token
	n := 1
	op := t.Value
	switch t.Type {
	case models.TokenTypeIdentifier:
		if !p.peekValueIs(1, "(") || !p.isWord("OPERATOR") {
			return nil, false, nil
		}
		op, n = p.qualifiedOperator()
		if n == 0 {
			return nil, false, nil
		}
	case models.TokenTypeCustomBinaryOperator, models.TokenTypeAtSign, models.TokenTypeAtAt,
		models.TokenTypeCaretAt, models.TokenTypeSharp, models.TokenTypeTilde,
		models.TokenTypeTildeAsterisk, models.TokenTypeExclamationMarkTilde, models.TokenTypeExclamationMarkTildeAsterisk,
		models.TokenTypeExclamationMark, models.TokenTypeDoubleEq, models.TokenTypeSpaceship, models.TokenTypeShiftLeft, models.TokenTypeShiftRight,
		models.TokenTypePipe, models.TokenTypeStringConcat, models.TokenTypeAmpersand, models.TokenTypeOverlap,
		models.TokenTypeArrow, models.TokenTypeLongArrow, models.TokenTypeHashArrow, models.TokenTypeHashLongArrow,
		models.TokenTypeHashMinus, models.TokenTypeAtArrow, models.TokenTypeArrowAt, models.TokenTypeQuestion,
		models.TokenTypeQuestionPipe, models.TokenTypeQuestionAnd:
	default:
		return nil, false, nil
	}
	// Retain the existing AST shape of PostgreSQL's built-in math operators.
	var builtin ast.UnaryOperator
	switch op {
	case "@":
		builtin = ast.PGAbs
	case "|/":
		builtin = ast.PGSquareRoot
	case "||/":
		builtin = ast.PGCubeRoot
	case "!!":
		builtin = ast.PGPrefixFactorial
	case "~":
		builtin = ast.PGBitwiseNot
	}
	pos := p.currentLocation()
	for range n {
		p.advance()
	}
	operand, err := p.parseOtherOperatorOperand()
	if err != nil {
		return nil, true, err
	}
	if builtin != 0 {
		return &ast.UnaryExpression{Operator: builtin, Expr: operand, Pos: pos}, true, nil
	}
	return &ast.PrefixOperatorExpression{Operator: op, Expr: operand, Pos: pos}, true, nil
}

var postgresPrefixTypes = newTokenTypeSet(
	models.TokenTypeCustomBinaryOperator, models.TokenTypeAtSign, models.TokenTypeAtAt,
	models.TokenTypeCaretAt, models.TokenTypeSharp, models.TokenTypeTilde,
	models.TokenTypeTildeAsterisk, models.TokenTypeExclamationMarkTilde, models.TokenTypeExclamationMarkTildeAsterisk,
	models.TokenTypeExclamationMark, models.TokenTypeDoubleEq, models.TokenTypeSpaceship, models.TokenTypeShiftLeft, models.TokenTypeShiftRight,
	models.TokenTypePipe, models.TokenTypeStringConcat, models.TokenTypeAmpersand, models.TokenTypeOverlap,
	models.TokenTypeArrow, models.TokenTypeLongArrow, models.TokenTypeHashArrow, models.TokenTypeHashLongArrow,
	models.TokenTypeHashMinus, models.TokenTypeAtArrow, models.TokenTypeArrowAt, models.TokenTypeQuestion,
	models.TokenTypeQuestionPipe, models.TokenTypeQuestionAnd,
)

// readPostgresSortOperator consumes USING and a symbolic or qualified
// operator. All operator spellings are grammatical here. PostgreSQL checks
// that the chosen operator has an ordering strategy during type resolution.
func (p *Parser) readPostgresSortOperator() (string, error) {
	p.advance() // USING
	t := p.currentToken.Token
	if t.Quote == 0 && dialect.IsPostgreSQLOperatorName(t.Value) {
		p.advance()
		return t.Value, nil
	}
	if p.isWord("OPERATOR") && p.peekTypeAt(1) == models.TokenTypeLParen {
		if op, n := p.qualifiedOperator(); n > 0 {
			for range n {
				p.advance()
			}
			return op, nil
		}
	}
	return "", p.expectedError("sort operator after USING")
}
