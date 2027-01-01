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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) parseSQLServerSelectInto(in *ast.SelectInto) error {
	from, noted := p.currentPos, p.hasLostDelimiter
	name, quote, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return p.qualifiedNameError(err, "table name after INTO")
	}
	in.Table = name
	if p.isType(models.TokenTypeOn) {
		in.TableQuote = quote
		if p.hasLostDelimiter != noted {
			in.TableDots = p.recoverNameDots(from)
		}
		p.advance()
		in.Filegroup, err = p.parseSQLServerPlacement()
		if err == nil && in.Filegroup.PartitionColumn != nil {
			return p.expectedError("filegroup name without a partition column")
		}
	}
	return err
}

func (p *Parser) sqlServerSelectAssignmentAhead() bool {
	if v := p.currentToken.Token.Value; len(v) < 2 || v[0] != '@' || v[1] == '@' {
		return false
	}
	op, eq := p.peekAt(1), p.peekAt(2)
	return eq.Token.Type == models.TokenTypeEq && eq.Start == op.End && ast.IsCompoundAssignmentOperator(op.Token.Value)
}

func (p *Parser) parseSQLServerSelectAssignment() (ast.Expression, error) {
	variable, err := p.parsePrimaryExpression()
	if err != nil {
		return nil, err
	}
	op, err := p.parseAssignmentOperator()
	if err != nil {
		return nil, err
	}
	value, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	return &ast.SQLServerSelectAssignment{Variable: variable, Operator: op, Value: value}, nil
}

func sqlServerTableSource(ref *ast.TableReference) *ast.SQLServerTableSource {
	m := tableModifiers(ref)
	if m.Dialect == nil {
		m.Dialect = &ast.DialectTable{}
	}
	if m.Dialect.SQLServer == nil {
		m.Dialect.SQLServer = &ast.SQLServerTableSource{}
	}
	return m.Dialect.SQLServer
}

func (p *Parser) parseSQLServerBareHints(ref *ast.TableReference, beforeAlias bool) error {
	tableModifiers(ref).HintsNoWith = true
	p.advance() // (
	for {
		ref.TableHints = append(ref.TableHints, strings.ToUpper(p.currentToken.Token.Value))
		p.advance()
		if !p.matchType(models.TokenTypeComma) {
			break
		}
		if !p.isBareTableHintToken() {
			return p.expectedError("table hint")
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after table hints")
	}
	if beforeAlias && (p.isType(models.TokenTypeAs) || p.isTableAliasToken() && !p.isTSQLStatementStart()) {
		sqlServerTableSource(ref).HintsBeforeAlias = true
	}
	return nil
}
