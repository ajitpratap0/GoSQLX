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

func (p *Parser) isClickHouseArrayJoinStart() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeArray:
		return true
	case models.TokenTypeLeft, models.TokenTypeInner:
		return p.peekTypeAt(1) == models.TokenTypeArray
	default:
		return false
	}
}

// parseSelectArrayJoins parses ARRAY JOINs mixed with ordinary joins. A single
// last ARRAY JOIN keeps the existing SelectStatement.ArrayJoin representation.
func (p *Parser) parseSelectArrayJoins(s *ast.SelectStatement) error {
	if !p.isClickHouseArrayJoinStart() {
		return nil
	}
	arrayJoin, err := p.parseArrayJoinClause()
	if err != nil {
		return err
	}
	if !p.isClickHouseArrayJoinStart() && !p.isJoinKeyword() {
		s.ArrayJoin = arrayJoin
		return nil
	}
	if len(s.From) == 0 {
		return p.expectedError("FROM before interleaved ARRAY JOIN")
	}
	if s.Sample != nil {
		// The first table's SAMPLE belongs before the interleaved joins.
		s.From[0].EnsureModifiers().Sample = s.Sample
		s.Sample = nil
	}
	extras := s.EnsureExtras().EnsureClickHouse()
	for {
		p.marks |= markSourceForms
		extras.ArrayJoins = append(extras.ArrayJoins, ast.ArrayJoinPlacement{
			Clause: arrayJoin, After: len(s.Joins),
		})
		if p.isJoinKeyword() {
			s.Joins, err = p.parseJoinClauses(s.From[0], s.Joins)
			if err != nil {
				return err
			}
		}
		if !p.isClickHouseArrayJoinStart() {
			return nil
		}
		arrayJoin, err = p.parseArrayJoinClause()
		if err != nil {
			return err
		}
	}
}

// parseArrayJoinClause parses [INNER | LEFT] ARRAY JOIN expr [AS alias], ...
func (p *Parser) parseArrayJoinClause() (*ast.ArrayJoinClause, error) {
	clause := &ast.ArrayJoinClause{Pos: p.currentLocation()}
	clause.Left = p.matchType(models.TokenTypeLeft)
	if !clause.Left {
		clause.Inner = p.matchType(models.TokenTypeInner)
	}
	p.advance() // ARRAY
	if !p.matchType(models.TokenTypeJoin) {
		return nil, p.expectedError("JOIN after ARRAY")
	}
	for {
		expr, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		elem := ast.ArrayJoinElement{Expr: expr}
		if p.matchType(models.TokenTypeAs) {
			if !p.isAliasAfterAS() {
				return nil, p.expectedError("alias after AS in ARRAY JOIN")
			}
			elem.Alias = p.currentToken.Token.Value
			elem.AliasQuote = p.aliasNameQuoteOf(p.currentIdentQuote())
			p.advance()
		} else if !p.isClickHouseArrayJoinStart() && !p.isJoinKeyword() && p.canBeAlias() {
			elem.Alias = p.currentToken.Token.Value
			elem.AliasQuote = p.aliasNameQuoteOf(p.currentIdentQuote())
			elem.AliasBare = true
			p.advance()
		}
		clause.Elements = append(clause.Elements, elem)
		if !p.matchType(models.TokenTypeComma) {
			return clause, nil
		}
	}
}

// parseClickHouseStandaloneTotals reads WITH TOTALS without GROUP BY.
func (p *Parser) parseClickHouseStandaloneTotals(s *ast.SelectStatement) {
	if p.wordAt(1) == "TOTALS" {
		p.advance() // WITH
		p.advance() // TOTALS
		p.marks |= markSourceForms
		s.EnsureExtras().GroupByModifiers.WithTotals = true
	}
}

func (p *Parser) parseFillStaleness(fill *ast.WithFillClause) error {
	if fill.Staleness != nil {
		return p.expectedError("one STALENESS per WITH FILL")
	}
	p.advance() // STALENESS
	value, err := p.parseExpression()
	if err != nil {
		return err
	}
	p.marks |= markSourceForms
	fill.Staleness = value
	return nil
}
