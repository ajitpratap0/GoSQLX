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

func (p *Parser) mysqlCTASConflict() bool {
	if !p.isMySQLFamily() || !(p.isWord("IGNORE") || p.isWord("REPLACE")) {
		return false
	}
	switch p.peekTypeAt(1) {
	case models.TokenTypeAs, models.TokenTypeSelect, models.TokenTypeWith, models.TokenTypeLParen:
		return true
	case models.TokenTypeTable:
		return p.dialectTyped.SupportsTableQuery(false)
	}
	return false
}

func (p *Parser) mysqlBareQuery() bool {
	if !p.isMySQLFamily() {
		return false
	}
	// WITH (options) belongs to the table. Only a CTE starts a query.
	return p.isType(models.TokenTypeSelect) || p.isInsertQueryParenStart() ||
		p.isType(models.TokenTypeTable) && p.dialectTyped.SupportsTableQuery(false) ||
		p.isType(models.TokenTypeWith) && p.peekTypeAt(1) != models.TokenTypeLParen && !p.peekValueIs(1, "SYSTEM")
}

func (p *Parser) mysqlPartitionEngine(d *ast.PartitionDefinition) error {
	if p.isWord("STORAGE") {
		d.Storage = true
		p.advance()
	}
	p.advance()
	if p.isType(models.TokenTypeEq) {
		p.advance()
	}
	switch {
	case p.isWord("INNODB"):
		d.Engine = ast.PartitionEngineInnoDB
	case p.isWord("MYISAM"):
		d.Engine = ast.PartitionEngineMyISAM
	case p.IsMySQL() && p.isWord("NDB"):
		d.Engine = ast.PartitionEngineNDB
	case p.IsMySQL() && p.isWord("NDBCLUSTER"):
		d.Engine = ast.PartitionEngineNDBCluster
	case p.isMariaDB() && p.isWord("ARIA"):
		d.Engine = ast.PartitionEngineAria
	default:
		return p.expectedError("partition storage engine")
	}
	p.advance()
	return nil
}

func (p *Parser) parseIndexKeyExpression() (ast.Expression, error) {
	saved := p.scope
	p.scope = scopeIndexKey
	expr, err := p.parseExpression()
	p.scope = saved
	return expr, err
}
