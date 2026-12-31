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

// finishNestedQuerySettings consumes a SELECT suffix at the current query
// boundary, before the caller consumes a closing parenthesis or an INSERT
// resumes parsing. A statement-level SELECT handles its own suffix.
func (p *Parser) finishNestedQuerySettings(stmt ast.Statement, err error) (ast.Statement, error) {
	if err != nil || p.dialectTyped != dialect.ClickHouse || !p.isSettingsKeyword() {
		return stmt, err
	}
	if err := p.parseTrailingSelectSettings(stmt); err != nil {
		return nil, err
	}
	rightmostSelect(stmt).EnsureExtras().LocalSettings = true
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

// pushClickHouseFunctionSettings reads the final argument of mysql(...).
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
