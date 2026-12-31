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

// Leave .:Type and .^path for JSON access when reading a dotted name.
func (p *Parser) clickHouseJSONAccess() bool {
	return p.IsClickHouse() && (p.peekTypeAt(1) == models.TokenTypeColon || p.peekTypeAt(1) == models.TokenTypeCaret)
}

func (p *Parser) parseClickHouseJSONAccess(base ast.Expression) (ast.Expression, error) {
	e := &ast.FieldAccessExpression{Expr: base, Pos: p.currentLocation()}
	p.advance() // .
	if p.matchType(models.TokenTypeColon) {
		typ, err := p.parseDataType()
		if err != nil {
			return nil, err
		}
		e.DynamicType = true
		e.Field = typ
	} else {
		p.advance() // ^
		if !p.isQualifiedNamePart() {
			return nil, p.expectedError("JSON path after .^")
		}
		e.Subobject = true
		e.Field = p.currentToken.Token.Value
		e.QuoteStyle = p.currentIdentQuote()
		e.Quoted = e.QuoteStyle != 0
		p.advance()
	}
	return e, nil
}
