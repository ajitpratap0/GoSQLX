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

// Package parser - grouping.go
// SQL-99 advanced grouping operations: GROUPING SETS, ROLLUP, CUBE.

package parser

import (
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// used by ROLLUP and CUBE. Returns error if the list is empty.
func (p *Parser) parseGroupingExpressionList(keyword string) ([]ast.Expression, error) {
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after " + keyword)
	}
	p.advance() // Consume (

	// Check for empty list - not allowed for ROLLUP/CUBE
	if p.isType(models.TokenTypeRParen) {
		return nil, goerrors.InvalidSyntaxError(
			keyword+" requires at least one expression",
			p.currentLocation(),
			"",
		)
	}

	// Parse comma-separated expressions
	expressions := make([]ast.Expression, 0)
	for {
		expr, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		expressions = append(expressions, expr)

		// Check for comma (more expressions) or closing paren
		if p.isType(models.TokenTypeRParen) {
			break
		}
		if !p.isType(models.TokenTypeComma) {
			return nil, p.expectedError(", or ) in " + keyword)
		}
		p.advance() // Consume comma
		if p.duckDB() && p.isType(models.TokenTypeRParen) {
			break
		}
	}
	p.advance() // Consume )

	return expressions, nil
}

// parseRollup parses ROLLUP(col1, col2, ...) in GROUP BY clause
// ROLLUP generates hierarchical grouping sets from right to left
// Example: ROLLUP(a, b, c) generates: (a, b, c), (a, b), (a), ()
func (p *Parser) parseRollup() (*ast.RollupExpression, error) {
	p.advance() // Consume ROLLUP

	expressions, err := p.parseGroupingExpressionList("ROLLUP")
	if err != nil {
		return nil, err
	}

	return &ast.RollupExpression{
		Expressions: expressions,
	}, nil
}

// parseCube parses CUBE(col1, col2, ...) in GROUP BY clause
// CUBE generates all possible combinations of grouping sets
// Example: CUBE(a, b) generates: (a, b), (a), (b), ()
func (p *Parser) parseCube() (*ast.CubeExpression, error) {
	p.advance() // Consume CUBE

	expressions, err := p.parseGroupingExpressionList("CUBE")
	if err != nil {
		return nil, err
	}

	return &ast.CubeExpression{
		Expressions: expressions,
	}, nil
}

// parseGroupingSets parses GROUPING SETS(...) in GROUP BY clause
// Allows explicit specification of grouping sets
// Example: GROUPING SETS((a, b), (a), ()) generates exactly those three grouping sets
func (p *Parser) parseGroupingSets() (*ast.GroupingSetsExpression, error) {
	// GROUPING SETS nest (PostgreSQL); bound the recursion.
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > MaxRecursionDepth {
		return nil, goerrors.RecursionDepthLimitError(int(p.depth), MaxRecursionDepth, p.currentLocation(), "")
	}
	// Handle both "GROUPING SETS" as compound keyword or separate tokens
	if p.currentToken.Token.Value == "GROUPING SETS" {
		p.advance() // Consume "GROUPING SETS" compound token
	} else if p.isType(models.TokenTypeGrouping) {
		p.advance() // Consume GROUPING
		// Check for SETS - using literal comparison as fallback since SETS is not a standalone token type
		if p.currentToken.Token.Value != "SETS" && !p.isType(models.TokenTypeSets) {
			return nil, p.expectedError("SETS after GROUPING")
		}
		p.advance() // Consume SETS
	}

	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after GROUPING SETS")
	}
	p.advance() // Consume (

	// Parse comma-separated grouping sets
	sets := make([][]ast.Expression, 0)
	for {
		// Each set is either:
		// 1. A parenthesized list: (col1, col2)
		// 2. An empty set: ()
		// 3. A single column without parens: col1 (treated as (col1))

		var set []ast.Expression
		if p.isType(models.TokenTypeLParen) {
			p.advance() // Consume (
			// Parse expressions in this set
			set = make([]ast.Expression, 0)
			// Handle empty set: ()
			if !p.isType(models.TokenTypeRParen) {
				for {
					expr, err := p.parseExpression()
					if err != nil {
						return nil, err
					}
					set = append(set, expr)

					if p.isType(models.TokenTypeRParen) {
						break
					}
					if !p.isType(models.TokenTypeComma) {
						return nil, p.expectedError(", or ) in grouping set")
					}
					p.advance() // Consume comma
					if p.duckDB() && p.isType(models.TokenTypeRParen) {
						break
					}
				}
			}
			p.advance() // Consume )
		} else if p.isType(models.TokenTypeRollup) || p.isType(models.TokenTypeCube) {
			var expr ast.Expression
			var err error
			if p.isType(models.TokenTypeRollup) {
				expr, err = p.parseRollup()
			} else {
				expr, err = p.parseCube()
			}
			if err != nil {
				return nil, err
			}
			set = []ast.Expression{expr}
		} else if p.isGroupingSetsStart() {
			// Nested GROUPING SETS (...): its sets are concatenated into the
			// enclosing list.
			nested, err := p.parseGroupingSets()
			if err != nil {
				return nil, err
			}
			set = []ast.Expression{nested}
		} else {
			// Single column without parens
			expr, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			set = []ast.Expression{expr}
		}
		sets = append(sets, set)

		// Check for comma (more sets) or closing paren
		if p.isType(models.TokenTypeRParen) {
			break
		}
		if !p.isType(models.TokenTypeComma) {
			return nil, p.expectedError(", or ) in GROUPING SETS")
		}
		p.advance() // Consume comma
		if p.duckDB() && p.isType(models.TokenTypeRParen) {
			break
		}
	}
	p.advance() // Consume )

	return &ast.GroupingSetsExpression{
		Sets: sets,
	}, nil
}

// isGroupingSetsStart reports whether the current token starts GROUPING SETS,
// written as one compound token or as GROUPING followed by SETS.
func (p *Parser) isGroupingSetsStart() bool {
	return p.currentToken.Token.Value == "GROUPING SETS" ||
		(p.isType(models.TokenTypeGrouping) && strings.EqualFold(p.peekToken().Token.Value, "SETS"))
}
