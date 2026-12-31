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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// finishSelectOperandSettings reads settings before looking for a set
// operator. The final operand may keep the existing statement-level
// translation of operational settings.
func (p *Parser) finishSelectOperandSettings(stmt ast.Statement) error {
	sel, ok := stmt.(*ast.SelectStatement)
	if !ok {
		return nil
	}
	if err := p.parseTrailingSelectSettings(sel); err != nil {
		return err
	}
	if p.setOperatorPrecedence() != 0 || p.isType(models.TokenTypePipeInput) {
		sel.EnsureExtras().LocalSettings = true
	}
	return nil
}

// finishNestedQuerySettings marks the final SELECT's suffix as local to a
// subquery or INSERT source. FORMAT is a statement-level option.
func (p *Parser) finishNestedQuerySettings(stmt ast.Statement, err error) (ast.Statement, error) {
	if err != nil || p.dialectTyped != dialect.ClickHouse {
		return stmt, err
	}
	if sel := rightmostSelect(stmt); sel != nil {
		if p.isType(models.TokenTypeRParen) && sel.DialectExtras().OutputFormat != "" {
			return nil, p.expectedError("FORMAT outside the subquery")
		}
		if len(sel.Settings) > 0 {
			sel.EnsureExtras().LocalSettings = true
		}
	}
	return stmt, nil
}

func (p *Parser) parseClickHouseSettingValue() (ast.Expression, error) {
	if p.isType(models.TokenTypeLBrace) && p.dialectTyped == dialect.ClickHouse {
		return p.parseObjectLiteral()
	}
	return p.parseExpression()
}

// parseInsertFunctionPartition reads the optional PARTITION BY expression
// that follows an INSERT INTO FUNCTION target.
func (p *Parser) parseInsertFunctionPartition(stmt *ast.InsertStatement) error {
	p.advance() // PARTITION
	if !p.matchType(models.TokenTypeBy) {
		return p.expectedError("BY after PARTITION")
	}
	expr, err := p.parseExpression()
	if err != nil {
		return err
	}
	stmt.EnsureExtras().FunctionPartitionBy = expr
	return nil
}

func (p *Parser) parseFunctionCall(name string) (*ast.FunctionCall, error) {
	return p.parseFunctionCallWithTableSettings(name, false)
}

// ClickHouse enables the final SETTINGS argument in a table-function call
// even when its name is unknown. Scalar calls have ordinary arguments.
func (p *Parser) parseTableFunctionArguments(name string) (*ast.FunctionCall, error) {
	return p.parseFunctionCallWithTableSettings(name, p.dialectTyped == dialect.ClickHouse)
}

// pushClickHouseFunctionSettings reads the final argument of a table function.
func (p *Parser) pushClickHouseFunctionSettings() error {
	pos := p.currentLocation()
	settings, err := p.parseInsertSettings()
	if err != nil {
		return err
	}
	if !p.isType(models.TokenTypeRParen) {
		return p.expectedError(") after table function SETTINGS")
	}
	p.exprPushOutOfLine(&ast.FunctionSettingsArgument{Settings: settings, Pos: pos})
	return nil
}

func (p *Parser) parseTrailingInsertSettings(stmt *ast.InsertStatement, queryStart int) error {
	parens := 0
	for i := queryStart; i < p.currentPos && p.tokens[i].Token.Type == models.TokenTypeLParen; i++ {
		parens++
	}
	settings, err := p.parseInsertSettings()
	if err != nil {
		return err
	}
	extras := stmt.EnsureExtras()
	extras.TrailingSettings = settings
	extras.TrailingSettingsParens = parens
	return nil
}
