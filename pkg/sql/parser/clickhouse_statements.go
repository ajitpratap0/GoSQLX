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

func (p *Parser) parseClickHouseRefresh() (*ast.RefreshInterval, error) {
	p.advance()
	if !p.isUnquotedWord("EVERY") {
		return nil, p.expectedError("EVERY")
	}
	p.advance()
	if !p.isNumericLiteral() {
		return nil, p.expectedError("refresh period")
	}
	n, err := p.parsePrimaryExpression()
	if err != nil {
		return nil, err
	}
	unit := keywordIn(p.wordAt(0), "SECOND", "MINUTE", "HOUR", "DAY", "WEEK", "MONTH", "YEAR")
	if unit == "" {
		return nil, p.expectedError("refresh interval unit")
	}
	p.advance()
	return &ast.RefreshInterval{Count: n, Unit: unit}, nil
}

func (p *Parser) isPasteJoin() bool {
	if !p.IsClickHouse() || !p.isUnquotedWord("PASTE") || p.peekTypeAt(1) != models.TokenTypeJoin {
		return false
	}
	// With an explicit join condition, paste is the left table's alias.
	// Ignore nested queries and stop before the next join.
	depth := 0
	for i := p.currentPos + 2; i < len(p.tokens); i++ {
		t := p.tokens[i].Token.Type
		if depth == 0 {
			switch t {
			case models.TokenTypeOn, models.TokenTypeUsing:
				return false
			case models.TokenTypeJoin, models.TokenTypeWhere, models.TokenTypeComma,
				models.TokenTypeRParen, models.TokenTypeUnion, models.TokenTypeSemicolon:
				return true
			}
		}
		switch t {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			depth--
		}
	}
	return true
}

func (p *Parser) parseClickHouseDescribe(keyword, kind string) (ast.Statement, error) {
	d := &ast.DescribeStatement{Keyword: keyword, ObjectKind: kind}
	pos := p.currentLocation()
	if p.matchType(models.TokenTypeLParen) {
		q, err := p.parseSubquery()
		if err != nil {
			return nil, err
		}
		if p.hasStatementSettings() {
			if err := p.parseTrailingSelectSettings(q); err != nil {
				return nil, err
			}
		}
		if !p.matchType(models.TokenTypeRParen) {
			return nil, p.expectedError(") after query")
		}
		d.Source = &ast.SubqueryExpression{Subquery: q, Pos: pos}
	} else {
		name, q, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return nil, err
		}
		ref := ast.TableReference{Name: name, NameQuote: q}
		if err = p.parseTableFunctionCall(&ref); err != nil {
			return nil, err
		}
		if ref.TableFunc == nil {
			return nil, p.expectedError("table function")
		}
		d.Source = ref.TableFunc
	}
	return p.finishClickHouseDescribe(d)
}

func (p *Parser) parseClickHouseInsertStar() ([]ast.Expression, error) {
	star := &ast.Identifier{Name: "*", Pos: p.currentLocation()}
	p.advance()
	e, err := p.parseStarModifiers(star)
	if err != nil {
		return nil, err
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after wildcard")
	}
	return []ast.Expression{e}, nil
}

func (p *Parser) parseClickHouseInfile(s *ast.InsertStatement) (ast.Statement, error) {
	p.advance()
	p.advance()
	if !p.isStringLiteral() {
		return nil, p.expectedError("file path after FROM INFILE")
	}
	s.EnsureExtras().Infile = p.parseStringLiteralExpr()
	if p.isUnquotedWord("COMPRESSION") {
		p.advance()
		if !p.isStringLiteral() {
			return nil, p.expectedError("compression method")
		}
		s.Extras.Compression = p.parseStringLiteralExpr()
	}
	if p.isUnquotedWord("FORMAT") {
		if err := p.parseInsertFormat(s); err != nil {
			return nil, err
		}
	}
	return s, nil
}
