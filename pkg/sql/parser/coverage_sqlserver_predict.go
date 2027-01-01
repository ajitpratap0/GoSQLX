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

func (p *Parser) parseSQLServerPredict(ref *ast.TableReference) error {
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return err
	}
	p.advance() // (
	p.advance() // MODEL
	p.advance() // =
	x := &ast.SQLServerPredict{}
	if x.Model, err = p.parseExpression(); err != nil {
		return err
	}
	if !p.matchType(models.TokenTypeComma) || !p.isUnquotedWord("DATA") {
		return p.expectedError(", DATA = table source")
	}
	p.advance()
	if !p.matchType(models.TokenTypeEq) {
		return p.expectedError("= after DATA")
	}
	if x.Data, err = p.parseFromTableReference(); err != nil {
		return err
	}
	if x.Data.Alias != "" {
		x.Data.AliasAS = true
	}
	if p.matchType(models.TokenTypeComma) {
		if !p.isUnquotedWord("RUNTIME") {
			return p.expectedError("RUNTIME after DATA")
		}
		p.advance()
		if !p.matchType(models.TokenTypeEq) || !p.isUnquotedWord("ONNX") {
			return p.expectedError("= ONNX after RUNTIME")
		}
		p.advance()
		x.ONNX = true
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after PREDICT arguments")
	}
	schema, err := p.parseSQLServerRowsetSchema(false)
	if err != nil {
		return err
	}
	src := sqlServerTableSource(ref)
	src.Predict, src.Schema = x, schema
	return nil
}
