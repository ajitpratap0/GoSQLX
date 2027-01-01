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

func (p *Parser) parseClickHouseStorageOrder(e *ast.TableEngineClauses) (ast.Expression, error) {
	offset := 0
	if p.isUnquotedWord("TUPLE") && p.peekTypeAt(1) == models.TokenTypeLParen {
		offset = 1
	}
	if p.peekTypeAt(offset) == models.TokenTypeLParen && p.storageOrderListNeedsParsing(offset) {
		return nil, p.parseStorageOrderList(e, offset)
	}
	expr, err := p.parseEngineExpr()
	if err != nil {
		return nil, err
	}
	direction := ast.ClickHouseStorageDirection(p.utilityWord(p.currentPos))
	if direction == "" {
		return expr, nil
	}
	p.advance()
	p.marks |= markSourceForms
	e.StorageOrder = &ast.ClickHouseStorageOrder{
		Keys: []ast.ClickHouseStorageKey{{Expr: expr, Direction: direction}},
	}
	return nil, nil
}

// The expression parser already reads a normal tuple or tuple() call. Only
// inspect the top level for storage sort directions or a trailing comma.
func (p *Parser) storageOrderListNeedsParsing(offset int) bool {
	if offset == 0 && p.peekTypeAt(1) == models.TokenTypeRParen {
		return true
	}
	depth := 0
	for i := p.currentPos + offset + 1; i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen, models.TokenTypeLBracket, models.TokenTypeLBrace:
			depth++
		case models.TokenTypeRParen, models.TokenTypeRBracket, models.TokenTypeRBrace:
			if depth == 0 {
				return false
			}
			depth--
		case models.TokenTypeComma:
			if depth == 0 && i+1 < len(p.tokens) && p.tokens[i+1].Token.Type == models.TokenTypeRParen {
				return true
			}
		case models.TokenTypeEOF, models.TokenTypeSemicolon:
			return false
		default:
			if depth == 0 && ast.ClickHouseStorageDirection(p.utilityWord(i)) != "" {
				return true
			}
		}
	}
	return false
}

func (p *Parser) parseStorageOrderList(e *ast.TableEngineClauses, offset int) error {
	order := &ast.ClickHouseStorageOrder{Parenthesized: true}
	p.marks |= markSourceForms
	e.StorageOrder = order
	if offset == 1 {
		order.Tuple = p.currentToken.Token.Value
		p.advance()
	}
	p.advance() // (
	if !p.isType(models.TokenTypeRParen) {
		directed := false
		for {
			expr, err := p.parseExpression()
			if err != nil {
				return err
			}
			key := ast.ClickHouseStorageKey{Expr: expr, Direction: ast.ClickHouseStorageDirection(p.utilityWord(p.currentPos))}
			if key.Direction != "" {
				directed = true
				p.advance()
			}
			order.Keys = append(order.Keys, key)
			if !p.matchType(models.TokenTypeComma) {
				break
			}
			if p.isType(models.TokenTypeRParen) {
				if directed {
					return p.expectedError("storage sort key")
				}
				order.TrailingComma = true
				break
			}
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after storage ORDER BY")
	}
	if order.Direction = ast.ClickHouseStorageDirection(p.utilityWord(p.currentPos)); order.Direction != "" {
		p.advance()
	}
	return nil
}
