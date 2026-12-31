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

// hasStatementSettings screens the uncommon trailing clause before calling
// the setting parser. Existing dialects continue to handle their own tails.
func (p *Parser) hasStatementSettings() bool {
	return len(p.currentToken.Token.Value) == len("SETTINGS") && p.dialectTyped.SupportsStatementSettings() && p.isUnquotedWord("SETTINGS")
}

func (p *Parser) parseClickHouseDeleteCluster(opts *ast.ClickHouseDeleteOptions) error {
	p.advance() // ON
	p.advance() // CLUSTER
	switch {
	case p.isStringLiteral():
		opts.OnCluster = p.parseStringLiteralExpr()
	case p.isIdentifier():
		opts.OnCluster = p.currentColumnIdent()
		p.advance()
	default:
		return p.expectedError("cluster name")
	}
	if !p.isType(models.TokenTypeWhere) {
		return p.expectedError("WHERE")
	}
	return nil
}

func (p *Parser) finishClickHouseDelete(stmt *ast.DeleteStatement) (ast.Statement, error) {
	if stmt.Where == nil {
		return nil, p.expectedError("WHERE before SETTINGS")
	}
	opts, err := p.parseQuerySettingsList()
	if err != nil {
		return nil, err
	}
	stmt.EnsureExtras().EnsureClickHouseDelete().Settings = opts
	return stmt, nil
}

func (p *Parser) finishClickHouseDescribe(desc *ast.DescribeStatement) (ast.Statement, error) {
	if (desc.Keyword == "DESCRIBE" || desc.Keyword == "DESC") && (desc.ObjectKind == "" || desc.ObjectKind == "TABLE") && p.hasStatementSettings() {
		settings, err := p.parseQuerySettingsList()
		if err != nil {
			return nil, err
		}
		desc.Settings = settings
	}
	return desc, nil
}

func (p *Parser) parseClickHouseInsertTail(stmt *ast.InsertStatement) error {
	settings, err := p.parseQuerySettingsList()
	if err == nil {
		stmt.EnsureExtras().TrailingSettings = settings
	}
	return err
}

func (p *Parser) isClickHouseDeleteCluster() bool {
	return p.isType(models.TokenTypeOn) && p.dialectTyped == dialect.ClickHouse && p.peekValueIs(1, "CLUSTER")
}

// DuckDB's utility parser otherwise accepts an arbitrary DESCRIBE tail.
func (p *Parser) rejectDescribeSettings() error {
	i := p.topLevelWord(p.currentPos+1, "SETTINGS")
	if i >= 0 && i+2 < len(p.tokens) && p.tokens[i+2].Token.Type == models.TokenTypeEq {
		p.seek(i)
		return p.expectedError("end of DESCRIBE")
	}
	return nil
}

func (p *Parser) parseClickHouseViewSettings(view *ast.ViewExtras) error {
	settings, err := p.parseQuerySettingsList()
	if err == nil {
		view.QuerySettings = settings
	}
	return err
}
