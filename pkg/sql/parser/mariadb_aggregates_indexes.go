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

func (p *Parser) mariaAggregateLimit(name string) bool {
	if !p.isType(models.TokenTypeLimit) {
		return false
	}
	return p.isMariaDB() && (equalsUpper(name, "GROUP_CONCAT") || equalsUpper(name, "JSON_ARRAYAGG"))
}

// LIMIT n OFFSET m and LIMIT m,n reverse the order of the operands.
func (p *Parser) parseMariaAggregateLimit(x *ast.FunctionExtras) error {
	p.advance() // LIMIT
	limit, err := p.parseExpression()
	if err != nil {
		return err
	}
	x.Limit = limit
	if !p.isAnyType(models.TokenTypeOffset, models.TokenTypeComma) {
		return nil
	}
	x.LimitComma = p.isType(models.TokenTypeComma)
	p.advance()
	second, err := p.parseExpression()
	if err != nil {
		return err
	}
	if x.LimitComma {
		x.Offset, x.Limit = x.Limit, second
	} else {
		x.Offset = second
	}
	return nil
}

func (p *Parser) mariaVectorIndex() bool {
	return p.isMariaDB() && p.isWord("VECTOR") && (p.peekValueIs(1, "INDEX") || p.peekValueIs(1, "KEY"))
}

func (p *Parser) mariaVectorOptions(tc *ast.TableConstraint) error {
	for p.isWord("M") || p.isWord("DISTANCE") {
		name := p.wordAt(0)
		if tc.Tail.HasIndexOption(name) {
			return p.duplicateClauseError(name)
		}
		p.advance()
		if p.isType(models.TokenTypeEq) {
			p.advance()
		}
		if name == "M" {
			if !p.isType(models.TokenTypeNumber) || !isDecimalDigitString(p.currentToken.Token.Value) {
				return p.expectedError("integer for M")
			}
		} else if !p.isWord("COSINE") && !p.isWord("EUCLIDEAN") {
			return p.expectedError("COSINE or EUCLIDEAN")
		}
		if tc.Tail == nil {
			tc.Tail = &ast.ConstraintTail{}
		}
		tc.Tail.Options = append(tc.Tail.Options, ast.ConstraintIndexOption{Name: name, Value: p.currentToken.Token.Value})
		p.advance()
	}
	return nil
}
