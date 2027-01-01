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

func (p *Parser) isClickHouseExplain(t models.TokenType) bool {
	return t == models.TokenTypeExplain && p.dialectTyped == dialect.ClickHouse
}

// parseClickHouseExplainSubquery reads EXPLAIN with its plan kind and
// key/value options in a FROM or JOIN subquery.
func (p *Parser) parseClickHouseExplainSubquery() (ast.Statement, error) {
	p.advance() // EXPLAIN
	p.marks |= markSourceForms
	explain := &ast.ExplainStatement{Keyword: "EXPLAIN", InSubquery: true}
	switch p.wordAt(0) {
	case "AST":
		explain.Mode = ast.ExplainAST
	case "SYNTAX":
		explain.Mode = ast.ExplainSyntax
	case "QUERY":
		if p.wordAt(1) != "TREE" {
			return nil, p.expectedError("QUERY TREE after EXPLAIN")
		}
		p.advance() // QUERY
		explain.Mode = ast.ExplainQueryTree
	case "PLAN":
		explain.Mode = ast.ExplainPlan
	case "PIPELINE":
		explain.Mode = ast.ExplainPipeline
	case "ESTIMATE":
		explain.Mode = ast.ExplainEstimate
	}
	if explain.Mode != 0 {
		p.advance() // kind
	}
	if p.peekTypeAt(1) == models.TokenTypeEq {
		options, err := p.parseSettingPairs()
		if err != nil {
			return nil, err
		}
		explain.Settings = options
	}
	if !p.isSubqueryStart() && !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("query after EXPLAIN")
	}
	query, err := p.parseQueryExpression("query after EXPLAIN")
	if err != nil {
		return nil, err
	}
	explain.Statement = query
	return explain, nil
}

func isClickHouseExplainQuery(stmt ast.Statement) bool {
	explain, ok := stmt.(*ast.ExplainStatement)
	return ok && explain.InSubquery
}

func (p *Parser) parseScalarQuery() (ast.Statement, error) {
	if p.isClickHouseExplain(p.currentToken.Token.Type) {
		return p.parseDerivedTableQuery()
	}
	return p.parseSubquery()
}
