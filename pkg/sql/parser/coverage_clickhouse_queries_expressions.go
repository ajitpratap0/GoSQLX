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
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// finishClickHouseExpressionAlias leaves AS to the parent grammar unless
// this expression is at a ClickHouse site that permits an optional alias.
func (p *Parser) finishClickHouseExpressionAlias(expr ast.Expression, err error) (ast.Expression, error) {
	if p.dialectTyped != dialect.ClickHouse {
		return expr, err
	}
	return p.finishExpressionAlias(expr, err)
}

// parseClickHouseAliasedExpression is for callers on the recursive path of
// every dialect, which call it in ClickHouse only and so keep a small frame.
func (p *Parser) parseClickHouseAliasedExpression() (ast.Expression, error) {
	return p.finishExpressionAlias(p.parseExpression())
}

// finishExpressionAlias is finishClickHouseExpressionAlias in ClickHouse.
func (p *Parser) finishExpressionAlias(expr ast.Expression, err error) (ast.Expression, error) {
	if err == nil && p.isType(models.TokenTypeAs) {
		return p.parseClickHouseExpressionAlias(expr)
	}
	return expr, err
}

// parseClickHouseExpressionAlias finishes an expression in a delimited list
// (parentheses, an array literal or function arguments). A clause that
// already owns its AS, such as SELECT or WITH, keeps parsing it itself.
func (p *Parser) parseClickHouseExpressionAlias(expr ast.Expression) (ast.Expression, error) {
	p.advance() // AS
	if !p.isAliasAfterAS() {
		return nil, p.expectedError("alias after AS")
	}
	p.marks |= markSourceForms
	alias := &ast.AliasedExpression{
		Expr: expr, Alias: p.currentToken.Token.Value,
		AliasQuote: p.aliasNameQuoteOf(p.currentIdentQuote()), Nested: true,
	}
	p.advance()
	return alias, nil
}

func (p *Parser) parseClickHouseEmptyTuple() (ast.Expression, error) {
	tuple := ast.GetTupleExpression()
	p.noteExprDraw(tuple)
	p.marks |= markSourceForms
	tuple.EmptyLiteral = true
	p.advance() // )
	return p.parseCompositeIndirection(tuple)
}

// parseClickHouseTuple reads the remainder after the first member. The comma
// of a one-member tuple distinguishes it from a parenthesized scalar.
func (p *Parser) parseClickHouseTuple(first ast.Expression) (ast.Expression, error) {
	tuple := ast.GetTupleExpression()
	p.noteExprDraw(tuple)
	tuple.Expressions = append(tuple.Expressions, first)
	for p.matchType(models.TokenTypeComma) {
		if p.isType(models.TokenTypeRParen) {
			p.marks |= markSourceForms
			tuple.Single = len(tuple.Expressions) == 1
			tuple.TrailingComma = !tuple.Single
			break
		}
		elem, err := p.parseExpression()
		if err == nil && p.isType(models.TokenTypeAs) {
			elem, err = p.parseClickHouseExpressionAlias(elem)
		}
		if err != nil {
			return nil, err
		}
		tuple.Expressions = append(tuple.Expressions, elem)
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	return p.parseCompositeIndirection(tuple)
}
