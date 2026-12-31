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

// At the top of a SQLite DEFAULT, NOT NULL starts a column constraint.
// Inside parentheses it remains a postfix operator. MaxRecursionDepth
// bounds the expression depth below the capacity of the padding byte.
func (p *Parser) parseColumnDefault() (ast.Expression, error) {
	if !p.IsSQLite() {
		return p.parseExpression()
	}
	saved := p.sqliteDefaultDepth
	p.sqliteDefaultDepth = uint8(p.depth + 1)
	expr, err := p.parseExpression()
	p.sqliteDefaultDepth = saved
	return expr, err
}

func (p *Parser) sqliteDeleteIndex(x *ast.DMLTargetFields) error {
	p.advance()
	p.advance() // INDEXED BY
	if !p.isIdentifier() {
		return p.expectedError("index name")
	}
	x.IndexedBy, x.IndexQuote = p.currentToken.Token.Value, p.currentNameQuote()
	p.advance()
	return nil
}

// Only the last SQLite conflict clause can omit its conflict target.
func (p *Parser) sqliteConflicts(s *ast.InsertStatement) error {
	last := s.OnConflict
	for p.isType(models.TokenTypeOn) && p.peekValueIs(1, "CONFLICT") {
		if len(last.Target) == 0 {
			return p.expectedError("target on preceding ON CONFLICT")
		}
		p.advance()
		p.advance()
		next, err := p.parseOnConflictClause()
		if err != nil {
			return err
		}
		x := s.EnsureExtras()
		x.MoreConflicts = append(x.MoreConflicts, next)
		last = next
	}
	return nil
}

func (p *Parser) sqliteNotNull(left ast.Expression) ast.Expression {
	pos := p.currentLocation()
	p.advance()
	p.advance()
	return &ast.BinaryExpression{Left: left, Operator: "IS NULL", Right: &ast.LiteralValue{Type: "null"}, Not: true, PostfixNull: true, Extras: &ast.BinaryExtras{SpacedNotNull: true}, Pos: pos}
}
