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
)

// postgresSubscriptTarget shares the expression parser's bounds and slice
// handling, including field selection on array elements. Wildcards cannot
// be assigned to.
func (p *Parser) postgresSubscriptTarget(base ast.Expression) (ast.Expression, error) {
	target, err := p.parseCompositeIndirection(base)
	if field, ok := target.(*ast.FieldAccessExpression); ok && field.Field == "*" && !field.Quoted {
		return nil, p.expectedError("assignable field")
	}
	return target, err
}

func (p *Parser) postgresReturningAliases() ([]ast.ReturningAlias, error) {
	p.advance() // WITH
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("(")
	}
	p.advance()
	var out []ast.ReturningAlias
	for {
		if !p.isWord("OLD") && !p.isWord("NEW") {
			return nil, p.expectedError("OLD or NEW")
		}
		a := ast.ReturningAlias{Old: p.isWord("OLD")}
		if len(out) == 2 || len(out) == 1 && out[0].Old == a.Old {
			return nil, p.duplicateClauseError(p.wordAt(0))
		}
		p.advance()
		if !p.isType(models.TokenTypeAs) {
			return nil, p.expectedError("AS")
		}
		p.advance()
		if !p.isAliasAfterAS() {
			return nil, p.expectedError("alias after AS")
		}
		a.Name, a.Quote = p.currentToken.Token.Value, p.currentNameQuote()
		out = append(out, a)
		p.advance()
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance()
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance()
	return out, nil
}

func (p *Parser) postgresUsingAlias(j *ast.JoinClause) error {
	p.advance()
	if !p.isAliasAfterAS() {
		return p.expectedError("alias after USING (...) AS")
	}
	if j.Right.ColumnAliases == nil {
		j.Right.ColumnAliases = &ast.ColumnAliasList{}
	}
	m := j.Right.ColumnAliases
	m.UsingAlias, m.UsingAliasQuote = p.currentToken.Token.Value, p.currentNameQuote()
	p.advance()
	return nil
}
