// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package parser

import (
	"strconv"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// isDuckDBMatchOperator reports whether the current token is one of the
// regular expression operators, which DuckDB reads at the level of its other
// symbolic operators, not as comparisons.
func (p *Parser) isDuckDBMatchOperator() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeTilde, models.TokenTypeTildeAsterisk,
		models.TokenTypeExclamationMarkTilde, models.TokenTypeExclamationMarkTildeAsterisk:
		return true
	}
	return false
}

// parseDuckDBArrowTail parses the -> operators after a comparison. -> binds
// looser than the comparisons and tighter than NOT, and is both the JSON
// extraction operator and the arrow of a lambda, x -> x + 1. Only the enclosing
// call knows whether the arrow is a direct argument.
func (p *Parser) parseDuckDBArrowTail(left ast.Expression) (ast.Expression, error) {
	for p.isType(models.TokenTypeArrow) {
		pos := p.currentLocation()
		p.advance() // Consume ->
		right, err := p.parseComparisonExpression()
		if err != nil {
			return nil, err
		}
		left = &ast.BinaryExpression{Left: left, Operator: "->", Right: right, Pos: pos}
	}
	return left, nil
}

// markDuckDBLambda marks only the outer arrow of a direct call argument.
// An arrow inside another expression (including a lambda body) is JSON access.
func markDuckDBLambda(arg ast.Expression) {
	if b, ok := arg.(*ast.BinaryExpression); ok && b.Operator == "->" && !b.Lambda && isLambdaParameters(b.Left) {
		b.Lambda = true
	}
}

// isLambdaParameters reports whether e is a name or a parenthesized list of
// names.
func isLambdaParameters(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.Identifier:
		return x.Table == "" && x.Name != "*"
	case *ast.ParenthesizedExpression:
		id, ok := x.Expr.(*ast.Identifier)
		return ok && isLambdaParameters(id)
	case *ast.TupleExpression:
		for _, item := range x.Expressions {
			if id, ok := item.(*ast.Identifier); !ok || !isLambdaParameters(id) {
				return false
			}
		}
		return len(x.Expressions) > 0
	}
	return false
}

// parseDuckDBPostfixExpression parses an operand and the AT TIME ZONE and
// COLLATE suffixes after it.
func (p *Parser) parseDuckDBPostfixExpression() (ast.Expression, error) {
	operand, err := p.parseDuckDBOperand()
	if err != nil {
		return nil, err
	}
	if t := p.currentToken.Token.Type; t == models.TokenTypeCollate || t == models.TokenTypeIdentifier {
		return p.parsePostfixOperators(operand)
	}
	return operand, nil
}

// parseDuckDBOperand parses a primary expression and the suffixes that bind
// tighter than every operator: casts, subscripts, struct fields, method calls
// and the factorial "!".
func (p *Parser) parseDuckDBOperand() (ast.Expression, error) {
	operand, err := p.parseDuckDBPrimary()
	if err != nil {
		return nil, err
	}
	fields := 0
	for {
		switch p.currentToken.Token.Type {
		case models.TokenTypeDoubleColon:
			if operand, err = p.parsePostfixCasts(operand); err != nil {
				return nil, err
			}
		case models.TokenTypeLBracket:
			if operand, err = p.parseDuckDBSubscripts(operand); err != nil {
				return nil, err
			}
		case models.TokenTypePeriod:
			if err := p.countField(&fields); err != nil {
				return nil, err
			}
			if operand, err = p.parseDuckDBField(operand); err != nil {
				return nil, err
			}
		case models.TokenTypeExclamationMark:
			if p.peekTypeAt(1) == models.TokenTypeExclamationMark && p.nextAdjacent(1) {
				return operand, nil // !! is not a DuckDB operator
			}
			operand = &ast.UnaryExpression{Operator: ast.PGPostfixFactorial, Expr: operand, Pos: p.currentLocation()}
			p.advance() // Consume !
		default:
			return operand, nil
		}
	}
}

// duckDBLambdaMethod recognizes .method(x -> ...), .method((x, i) -> ...)
// and .method(lambda x: ...). Leave other dotted calls to the qualified
// function parser, which also handles aggregate and window clauses.
func (p *Parser) duckDBLambdaMethod() bool {
	if p.peekTypeAt(2) != models.TokenTypeLParen {
		return false
	}
	if p.peekTypeAt(4) == models.TokenTypeArrow || p.peekValueIs(3, "LAMBDA") {
		return true
	}
	if p.peekTypeAt(3) != models.TokenTypeLParen {
		return false
	}
	i := 5
	for p.peekTypeAt(i) == models.TokenTypeComma {
		i += 2
	}
	return p.peekTypeAt(i) == models.TokenTypeRParen && p.peekTypeAt(i+1) == models.TokenTypeArrow
}

// parseDuckDBField parses ".name", ".*" or the method call ".name(args)"
// after base; x.f(y) is f(x, y).
func (p *Parser) parseDuckDBField(base ast.Expression) (ast.Expression, error) {
	next := p.peekTypeAt(1)
	name := next == models.TokenTypeIdentifier || next == models.TokenTypeDoubleQuotedString ||
		next.IsKeyword() && isBareWord(p.peekAt(1).Token.Value)
	if name && p.peekTypeAt(2) == models.TokenTypeLParen {
		return p.parseMethodCall(base, true)
	}
	pos := p.currentLocation()
	p.advance() // Consume .
	star := next == models.TokenTypeAsterisk || next == models.TokenTypeMul
	if !name && !star {
		return nil, p.expectedError("field name or * after .")
	}
	field := &ast.FieldAccessExpression{Expr: base, Field: p.currentToken.Token.Value, Bare: true, Pos: pos}
	if star {
		field.Field = "*"
	} else {
		p.setMemberQuote(field)
	}
	p.advance() // Consume the name or *
	return field, nil
}

// parseDuckDBSubscripts parses the subscripts and slices after base: l[1],
// l[2:], l[1:4:2], l[:-:2]. A slice end written "-" is an open end.
func (p *Parser) parseDuckDBSubscripts(base ast.Expression) (ast.Expression, error) {
	for p.isType(models.TokenTypeLBracket) {
		p.advance() // Consume [
		part := func() (ast.Expression, error) {
			if p.isType(models.TokenTypeColon) || p.isType(models.TokenTypeRBracket) {
				return nil, nil
			}
			return p.parseExpression()
		}
		first, err := part()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeColon) {
			if first == nil {
				return nil, p.expectedError("list index or slice")
			}
			if !p.isType(models.TokenTypeRBracket) {
				return nil, p.expectedError("]")
			}
			p.advance() // Consume ]
			sub := ast.GetArraySubscriptExpression()
			p.noteExprDraw(sub)
			sub.Array = base
			sub.Indices = append(sub.Indices, first)
			base = sub
			continue
		}
		p.advance() // Consume :
		slice := ast.GetArraySliceExpression()
		p.noteExprDraw(slice)
		slice.Array, slice.Start = base, first
		if next := p.peekTypeAt(1); p.isType(models.TokenTypeMinus) && (next == models.TokenTypeColon || next == models.TokenTypeRBracket) {
			slice.OpenEnd = true
			p.advance() // Consume -
		} else if slice.End, err = part(); err != nil {
			return nil, err
		}
		if p.isType(models.TokenTypeColon) {
			p.advance() // Consume :
			if slice.Step, err = part(); err != nil {
				return nil, err
			}
		}
		if !p.isType(models.TokenTypeRBracket) {
			return nil, p.expectedError("]")
		}
		p.advance() // Consume ]
		base = slice
	}
	return base, nil
}

// parseDuckDBPrimary parses the primary expressions that only DuckDB has and
// leaves every other one to parsePrimaryExpression.
func (p *Parser) parseDuckDBPrimary() (ast.Expression, error) {
	pos := p.currentLocation()
	switch p.currentToken.Token.Type {
	case models.TokenTypeLParen:
		return p.parseDuckDBParen()
	case models.TokenTypeLBracket:
		return p.parseDuckDBList()
	case models.TokenTypeLBrace:
		return p.parseDuckDBEntries(false)
	case models.TokenTypeSharp:
		n, err := strconv.Atoi(p.peekAt(1).Token.Value)
		if err != nil || p.peekTypeAt(1) != models.TokenTypeNumber {
			break
		}
		p.advance() // Consume #
		p.advance() // Consume the number
		return &ast.PositionalReference{Position: n, Pos: pos}, nil
	case models.TokenTypeAsterisk, models.TokenTypeMul:
		if p.peekValueIs(1, "COLUMNS") && p.peekTypeAt(2) == models.TokenTypeLParen {
			p.advance() // Consume *
			return p.parseDuckDBPrefix(ast.Unpack, pos, p.parseUnaryOperand)
		}
	case models.TokenTypeTilde:
		p.advance() // Consume ~
		return p.parseDuckDBPrefix(ast.PGBitwiseNot, pos, p.parseOtherOperatorOperand)
	case models.TokenTypeExclamationMark:
		p.advance() // Consume !
		return p.parseDuckDBPrefix(ast.BangNot, pos, p.parseOtherOperatorOperand)
	case models.TokenTypeAtSign:
		p.advance() // Consume @
		return p.parseDuckDBPrefix(ast.PGAbs, pos, p.parseOtherOperatorOperand)
	case models.TokenTypeIdentifier:
		if p.currentToken.Token.Quote != 0 {
			break
		}
		switch v := p.currentToken.Token.Value; {
		case len(v) == len("MAP") && equalsUpper(v, "MAP") && p.peekTypeAt(1) == models.TokenTypeLBrace:
			p.advance() // Consume MAP
			return p.parseDuckDBEntries(true)
		case len(v) == len("LAMBDA") && equalsUpper(v, "LAMBDA"):
			return p.parseDuckDBLambda()
		}
	case models.TokenTypeSingleQuotedString, models.TokenTypeString:
		if next := p.peekAt(1); next.Token.Type == p.currentToken.Token.Type && next.Start.Line > p.currentToken.End.Line {
			return p.parseDuckDBStringParts()
		}
	case models.TokenTypeCase, models.TokenTypeCast, models.TokenTypeInterval, models.TokenTypeArray,
		models.TokenTypeExists, models.TokenTypeRow, models.TokenTypeValues, models.TokenTypeGrouping:
	default:
		if p.isDuckDBName() {
			// parseIdentifierPrimary reads the name from the current token.
			tok := *p.currentToken
			tok.Token.Type = models.TokenTypeIdentifier
			p.currentToken = &tok
			expr, err := p.parseIdentifierPrimary()
			if fc, ok := expr.(*ast.FunctionCall); ok && fc.NameQuote == 0 && p.names != namesStable && ast.IsReservedNameWord(fc.Name) {
				fc.NameQuote = fc.NameQuote.WithBareHash(true) // list(a), filter(a, f)
			}
			return expr, err
		}
	}
	return p.parsePrimaryExpression()
}

// parseDuckDBStringParts parses string literals on successive lines, which
// SQL joins into one: 'a'
// 'b' is 'ab'.
func (p *Parser) parseDuckDBStringParts() (ast.Expression, error) {
	lit, ok := p.parseStringLiteralExpr().(*ast.LiteralValue)
	if !ok {
		return nil, p.expectedError("string literal")
	}
	for p.isType(models.TokenTypeSingleQuotedString) || p.isType(models.TokenTypeString) {
		text, _ := lit.Value.(string)
		lit.Value = text + p.currentToken.Token.Value
		p.advance()
	}
	return lit, nil
}

// parseDuckDBPrefix parses the operand of a prefix operator that has been
// consumed.
func (p *Parser) parseDuckDBPrefix(op ast.UnaryOperator, pos models.Location, operand func() (ast.Expression, error)) (ast.Expression, error) {
	expr, err := operand()
	if err != nil {
		return nil, err
	}
	return &ast.UnaryExpression{Operator: op, Expr: expr, Pos: pos}, nil
}

// parseDuckDBLambda parses LAMBDA x, y: body. The body is a full expression.
func (p *Parser) parseDuckDBLambda() (ast.Expression, error) {
	pos := p.currentLocation()
	p.advance() // Consume LAMBDA
	var params []ast.Expression
	for {
		name, err := p.parseDuckDBNameIdent()
		if err != nil {
			return nil, err
		}
		params = append(params, name)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume ,
		if p.isType(models.TokenTypeColon) {
			break
		}
	}
	if !p.isType(models.TokenTypeColon) {
		return nil, p.expectedError(": after the lambda parameters")
	}
	p.advance() // Consume :
	body, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	left := params[0]
	if len(params) > 1 {
		left = &ast.TupleExpression{Expressions: params}
	}
	return &ast.BinaryExpression{Left: left, Operator: "->", Right: body, Lambda: true, Extras: &ast.BinaryExtras{LambdaKeyword: true}, Pos: pos}, nil
}

// parseDuckDBParen parses what follows "(": a subquery, a parenthesized
// expression, or a row: (), (a,), (a, b).
func (p *Parser) parseDuckDBParen() (ast.Expression, error) {
	pos := p.currentLocation()
	if p.isDuckDBParenthesizedQuery() {
		p.advance() // Consume (
		query, err := p.parseSubqueryExpression()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )
		return &ast.SubqueryExpression{Subquery: query, Pos: pos}, nil
	}
	p.advance() // Consume (
	items, trailing, err := p.parseDuckDBExprList(models.TokenTypeRParen)
	if err != nil {
		return nil, err
	}
	if len(items) == 1 && !trailing {
		return &ast.ParenthesizedExpression{Expr: items[0], Pos: pos}, nil
	}
	return &ast.TupleExpression{Expressions: items, Single: len(items) == 1}, nil
}

// isDuckDBParenthesizedQuery reports whether the "(" at the current token
// opens a query, possibly through further parentheses that hold the first
// operand of a set operation: (SELECT 1), ((SELECT 1) UNION (SELECT 2)). The
// inner pair of ((SELECT 1)) alone is a subquery in a parenthesized
// expression.
func (p *Parser) isDuckDBParenthesizedQuery() bool {
	if p.isQueryStartAt(1) {
		return true
	}
	if p.peekTypeAt(1) != models.TokenTypeLParen {
		return false
	}
	n := 1
	for p.peekTypeAt(n) == models.TokenTypeLParen {
		n++
	}
	if !p.isQueryStartAt(n) {
		return false
	}
	end := p.skipParenGroupAt(1)
	if end < 0 {
		return false
	}
	switch p.peekTypeAt(end) {
	case models.TokenTypeUnion, models.TokenTypeExcept, models.TokenTypeIntersect,
		models.TokenTypeOrder, models.TokenTypeLimit:
		return true
	}
	return false
}

// parseSubqueryExpression parses the query of a subquery expression, which
// may also start with VALUES or "(".
func (p *Parser) parseSubqueryExpression() (ast.Statement, error) {
	if p.isType(models.TokenTypeLParen) || p.isType(models.TokenTypeValues) {
		return p.parseDerivedTableQuery()
	}
	return p.parseSubquery()
}

// parseDuckDBExprList parses a comma-separated list of expressions up to and
// including the closing token. A trailing comma is allowed and reported.
func (p *Parser) parseDuckDBExprList(end models.TokenType) (items []ast.Expression, trailing bool, err error) {
	for !p.isType(end) {
		item, err := p.parseDuckDBArg()
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
		if trailing = p.isType(models.TokenTypeComma); trailing {
			p.advance() // Consume ,
		} else if !p.isType(end) {
			return nil, false, p.expectedError(", or closing bracket")
		}
	}
	p.advance() // Consume the closing token
	return items, trailing, nil
}

// parseDuckDBArg parses one argument of a method call or an element of a
// row: an expression, a named argument (name := value) or a wildcard with
// modifiers.
func (p *Parser) parseDuckDBArg() (ast.Expression, error) {
	if next := p.peekTypeAt(1); (next == models.TokenTypeAssignment || next == models.TokenTypeRArrow) && p.isWordToken() {
		arg := &ast.NamedArgument{
			Name: p.currentToken.Token.Value, Pos: p.currentLocation(),
			Bare: p.currentToken.Token.Quote == 0 && !p.isType(models.TokenTypeDoubleQuotedString), ColonEquals: next == models.TokenTypeAssignment,
		}
		p.advance() // Consume the name
		p.advance() // Consume := or =>
		var err error
		arg.Value, err = p.parseExpression()
		return arg, err
	}
	arg, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	if isStarArg(arg) && p.isStarModifierStart() {
		return p.parseStarModifiers(arg)
	}
	return arg, nil
}

// parseDuckDBList parses a list literal or a list comprehension; the current
// token is "[".
func (p *Parser) parseDuckDBList() (ast.Expression, error) {
	pos := p.currentLocation()
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	p.advance() // Consume [
	list := ast.GetArrayConstructor()
	p.noteExprDraw(list)
	list.Bracket = true
	for !p.isType(models.TokenTypeRBracket) {
		item, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		if len(list.Elements) == 0 && p.isUnquotedWord("FOR") {
			return p.parseDuckDBComprehension(item, pos)
		}
		list.Elements = append(list.Elements, item)
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume ,
		} else if !p.isType(models.TokenTypeRBracket) {
			return nil, p.expectedError(", or ]")
		}
	}
	p.advance() // Consume ]
	return list, nil
}

// parseDuckDBComprehension parses the rest of [element FOR x[, i] IN list
// [IF condition]]; the current token is FOR.
func (p *Parser) parseDuckDBComprehension(element ast.Expression, pos models.Location) (ast.Expression, error) {
	list := &ast.ListComprehension{Element: element, Pos: pos}
	p.advance() // Consume FOR
	for {
		name, err := p.parseDuckDBNameIdent()
		if err != nil {
			return nil, err
		}
		list.Vars = append(list.Vars, name)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume ,
		if p.isType(models.TokenTypeIn) {
			break
		}
	}
	if !p.isType(models.TokenTypeIn) {
		return nil, p.expectedError("IN after the loop variable")
	}
	p.advance() // Consume IN
	var err error
	if list.List, err = p.parseExpression(); err != nil {
		return nil, err
	}
	if p.isType(models.TokenTypeIf) || p.isUnquotedWord("IF") {
		p.advance() // Consume IF
		if list.If, err = p.parseExpression(); err != nil {
			return nil, err
		}
	}
	if !p.isType(models.TokenTypeRBracket) {
		return nil, p.expectedError("]")
	}
	p.advance() // Consume ]
	return list, nil
}

// parseDuckDBEntries parses a struct literal {'a': 1, b: 2}, or with isMap
// the entries of MAP {key: value}, whose keys are expressions. The current
// token is "{".
func (p *Parser) parseDuckDBEntries(isMap bool) (ast.Expression, error) {
	obj := &ast.ObjectLiteral{Map: isMap, Pos: p.currentLocation()}
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	p.advance() // Consume {
	for !p.isType(models.TokenTypeRBrace) {
		var entry ast.ObjectEntry
		switch {
		case isMap:
			entry.Key, err = p.parseExpression()
		case p.isStringLiteral():
			entry.Key = p.parseStringLiteralExpr()
		default:
			entry.Key, err = p.parseDuckDBNameIdent()
		}
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeColon) {
			return nil, p.expectedError(": after the key")
		}
		p.advance() // Consume :
		if entry.Value, err = p.parseExpression(); err != nil {
			return nil, err
		}
		obj.Entries = append(obj.Entries, entry)
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume ,
		} else if !p.isType(models.TokenTypeRBrace) {
			return nil, p.expectedError(", or }")
		}
	}
	p.advance() // Consume }
	return obj, nil
}

// parseDuckDBBareIn parses the operand of "x IN list" written without
// parentheses, which tests whether the list contains x.
func (p *Parser) parseDuckDBBareIn(left ast.Expression, not bool, pos models.Location) (ast.Expression, error) {
	list, err := p.parseDuckDBOperand()
	if err != nil {
		return nil, err
	}
	return &ast.InExpression{Expr: left, List: []ast.Expression{list}, Not: not, Bare: true, Pos: pos}, nil
}
