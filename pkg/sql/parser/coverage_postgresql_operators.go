// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// postgresPrefixExpression parses a symbolic prefix from PostgreSQL's
// "any other operator" level. The pair cases also accept older token streams
// supplied directly to the parser by callers.
func (p *Parser) postgresPrefixExpression() (ast.Expression, error) {
	pos := p.currentLocation()
	op := p.currentToken.Token.Value
	if p.nextAdjacent(1) {
		next := p.peekTypeAt(1)
		switch {
		case (op == "|" || op == "||") && next == models.TokenTypeDiv:
			op += "/"
			p.advance()
		case op == "!" && next == models.TokenTypeExclamationMark:
			op = "!!"
			p.advance()
		}
	}
	if op == "!" || op == "?" {
		// MySQL's NOT and a driver's parameter (?1); PostgreSQL has neither
		// as a prefix operator.
		return nil, p.errUnexpectedPrimary()
	}
	p.advance()
	operand, err := p.parseOtherOperatorOperand()
	if err != nil {
		return nil, err
	}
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
	if builtin != 0 {
		return &ast.UnaryExpression{Operator: builtin, Expr: operand, Pos: pos}, nil
	}
	p.markPostgreSQLForm()
	return &ast.PrefixOperatorExpression{Operator: op, Expr: operand, Pos: pos}, nil
}

func (p *Parser) postgresQualifiedPrefix() (ast.Expression, bool, error) {
	op, n := p.postgresQualifiedOperatorName()
	if n == 0 {
		return nil, false, nil
	}
	pos := p.currentLocation()
	for range n {
		p.advance()
	}
	expr, err := p.parseOtherOperatorOperand()
	if err != nil {
		return nil, true, err
	}
	p.markPostgreSQLForm()
	return &ast.PrefixOperatorExpression{Qualified: op, Expr: expr, Pos: pos}, true, nil
}

func (p *Parser) postgresQualifiedInfix(left ast.Expression, prec int) (ast.Expression, error) {
	op, n := p.postgresQualifiedOperatorName()
	if n == 0 {
		return nil, p.expectedError("qualified operator name")
	}
	pos := p.currentLocation()
	p.markPostgreSQLForm()
	for range n {
		p.advance()
	}
	right, err := p.parseBitwiseExpression(prec + 1)
	if err != nil {
		return nil, err
	}
	return &ast.BinaryExpression{Left: left, Right: right, CustomOp: op, Pos: pos}, nil
}

// postgresQualifiedOperatorName reads OPERATOR([schema.]symbol) from
// lookahead so an ordinary call of a function named operator still parses.
func (p *Parser) postgresQualifiedOperatorName() (*ast.CustomBinaryOperator, int) {
	if !p.isWord("OPERATOR") || p.peekTypeAt(1) != models.TokenTypeLParen {
		return nil, 0
	}
	var parts []string
	var quotes []ast.NameQuote
	i := 2
	for i < maxOperatorQualifierTokens && p.peekTypeAt(i+1) == models.TokenTypePeriod {
		t := p.peekAt(i).Token
		if t.Type != models.TokenTypeIdentifier && t.Type != models.TokenTypeDoubleQuotedString && p.wordAt(i) == "" {
			return nil, 0
		}
		if t.Quote == '"' || t.Type == models.TokenTypeDoubleQuotedString {
			quotes = nameQuoteList(quotes, len(parts), ast.QuotedName('"'))
		}
		parts = append(parts, t.Value)
		i += 2
	}
	t := p.peekAt(i).Token
	if t.Quote != 0 || !dialect.IsPostgreSQLOperatorName(t.Value) || p.peekTypeAt(i+1) != models.TokenTypeRParen {
		return nil, 0
	}
	return &ast.CustomBinaryOperator{Parts: append(parts, t.Value), Quotes: quotes}, i + 2
}

var postgresPrefixTypes = newTokenTypeSet(
	models.TokenTypeCustomBinaryOperator, models.TokenTypeAtSign, models.TokenTypeAtAt,
	models.TokenTypeCaretAt, models.TokenTypeSharp, models.TokenTypeTilde,
	models.TokenTypeTildeAsterisk, models.TokenTypeExclamationMarkTilde, models.TokenTypeExclamationMarkTildeAsterisk,
	models.TokenTypeExclamationMark, models.TokenTypeSpaceship, models.TokenTypeShiftLeft, models.TokenTypeShiftRight,
	models.TokenTypePipe, models.TokenTypeStringConcat, models.TokenTypeAmpersand, models.TokenTypeOverlap,
	models.TokenTypeArrow, models.TokenTypeLongArrow, models.TokenTypeHashArrow, models.TokenTypeHashLongArrow,
	models.TokenTypeHashMinus, models.TokenTypeAtArrow, models.TokenTypeArrowAt, models.TokenTypeQuestion,
	models.TokenTypeQuestionPipe, models.TokenTypeQuestionAnd,
)

// readPostgresSortOperator consumes USING and a symbolic or qualified
// operator. All operator spellings are grammatical here. PostgreSQL checks
// that the chosen operator has an ordering strategy during type resolution.
func (p *Parser) readPostgresSortOperator(order *ast.OrderByExpression) error {
	p.markPostgreSQLForm()
	p.advance() // USING
	t := p.currentToken.Token
	if t.Quote == 0 && dialect.IsPostgreSQLOperatorName(t.Value) {
		p.advance()
		order.UsingOperator = t.Value
		return nil
	}
	if op, n := p.postgresQualifiedOperatorName(); n > 0 {
		for range n {
			p.advance()
		}
		order.Expression = &ast.QualifiedSortExpression{Expr: order.Expression, Operator: op}
		return nil
	}
	return p.expectedError("sort operator after USING")
}

func (p *Parser) postgresOperatorQuantifier(offset int) bool {
	if p.peekTypeAt(offset+1) != models.TokenTypeLParen {
		return false
	}
	t := p.peekAt(offset).Token
	switch t.Type {
	case models.TokenTypeAny, models.TokenTypeAll, models.TokenTypeSome:
		return true
	case models.TokenTypeIdentifier:
		return t.Quote == 0 && equalsUpper(t.Value, "SOME")
	}
	return false
}
