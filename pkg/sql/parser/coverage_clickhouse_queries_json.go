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

// parseClickHouseJSONPath continues a path after its first .^, .@ or [].
// Qualified names before that operator retain their normal representation.
func (p *Parser) parseClickHouseJSONPath(base ast.Expression) (ast.Expression, error) {
	fields := 0
	for {
		switch {
		case p.isType(models.TokenTypePeriod):
			if err := p.countField(&fields); err != nil {
				return nil, err
			}
			field := &ast.FieldAccessExpression{Expr: base, Pos: p.currentLocation()}
			p.advance() // .
			switch p.currentToken.Token.Type {
			case models.TokenTypeColon:
				p.advance()
				typ, err := p.parseDataType()
				if err != nil {
					return nil, err
				}
				field.DynamicType, field.Field = true, typ
				return field, nil
			case models.TokenTypeCaret:
				field.Subobject = true
				p.advance()
			case models.TokenTypeAtSign:
				p.marks |= markSourceForms
				field.AtPath = true
				p.advance()
			case models.TokenTypePlaceholder:
				v := p.currentToken.Token.Value
				if len(v) < 2 || v[0] != '@' {
					return nil, p.expectedError("JSON path component after .")
				}
				p.marks |= markSourceForms
				field.AtPath, field.Field = true, v[1:]
				p.advance()
				base = field
				continue
			}
			if !p.isQualifiedNamePart() && !p.isFieldLabelWord() {
				return nil, p.expectedError("JSON path component after .")
			}
			field.Field = p.currentToken.Token.Value
			field.Bare = !field.Subobject && !field.AtPath
			field.QuoteStyle = p.currentIdentQuote()
			field.Quoted = field.QuoteStyle != 0
			p.advance()
			base = field
		case p.isType(models.TokenTypeLBracket) && p.peekTypeAt(1) == models.TokenTypeRBracket:
			if err := p.countField(&fields); err != nil {
				return nil, err
			}
			p.marks |= markSourceForms
			base = &ast.JSONArrayPathExpression{Expr: base, Pos: p.currentLocation()}
			p.advance() // [
			p.advance() // ]
		case p.isType(models.TokenTypeLBracket):
			var err error
			if base, err = p.parseArrayAccessExpression(base); err != nil {
				return nil, err
			}
		default:
			return base, nil
		}
	}
}

// parseClickHouseJSONArrayPath consumes the close of [] after an identifier
// path (the subscript parser has already consumed the opening bracket).
func (p *Parser) parseClickHouseJSONArrayPath(base ast.Expression) (ast.Expression, error) {
	p.marks |= markSourceForms
	expr := &ast.JSONArrayPathExpression{Expr: base, Pos: p.tokens[p.currentPos-1].Start}
	p.advance() // ]
	return p.parseClickHouseJSONPath(expr)
}
