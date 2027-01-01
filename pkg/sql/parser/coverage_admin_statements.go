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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// anyEngine reports whether no engine was named. A statement of a single
// engine is then read as before, kept as text, instead of refused.
func (p *Parser) anyEngine() bool {
	return p.dialectTyped == dialect.Generic || p.dialectTyped == dialect.Unknown
}

// These common structural objects never need administrative dispatch.
func (p *Parser) administrativeObjectAhead() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeTable, models.TokenTypeView, models.TokenTypeIndex:
		return false
	}
	return true
}

// parseAdministrativeDDL runs only on CREATE, ALTER and DROP. An object
// phrase can be specific to one engine even when the first word is shared
// (for example ALTER EVENT SESSION and MySQL's ALTER EVENT).
func (p *Parser) parseAdministrativeDDL(verb string) (ast.Statement, error) {
	offset, word := 0, p.wordAt(0)
	if verb == "CREATE" && word == "OR" && p.dialectTyped == dialect.Snowflake && p.wordAt(1) == "REPLACE" {
		offset, word = 2, p.wordAt(2)
	}
	kind, allowed := p.administrativeDDLKind(verb, word, offset)
	if kind == "" {
		return nil, nil
	}
	if !allowed {
		if p.anyEngine() {
			return nil, nil // kept as text and not checked
		}
		return nil, p.expectedError("dialect that supports " + kind)
	}
	start := p.currentPos - 1
	headEnd := p.currentPos + offset + strings.Count(kind, " ")
	return p.parseAdministrativeUtility(kind, start, headEnd)
}

func (p *Parser) administrativeDDLKind(verb, word string, i int) (string, bool) {
	if kind := p.sqlServerAdministrativeKind(verb, word, i); kind != "" {
		return kind, p.dialectTyped == dialect.SQLServer
	}
	if word == "GROUP" && (verb == "ALTER" || verb == "DROP") {
		return verb + " GROUP", p.dialectTyped == dialect.Redshift || p.dialectTyped == dialect.PostgreSQL
	}
	if kind := p.redshiftAdministrativeKind(verb, word, i); kind != "" {
		return kind, p.dialectTyped == dialect.Redshift
	}
	if kind := p.postgresAdministrativeKind(verb, word, i); kind != "" {
		return kind, p.dialectTyped == dialect.PostgreSQL
	}
	if kind := p.snowflakeAdministrativeKind(verb, word, i); kind != "" {
		return kind, p.dialectTyped == dialect.Snowflake
	}
	if kind := p.oracleAdministrativeKind(verb, word, i); kind != "" {
		return kind, p.dialectTyped == dialect.Oracle
	}
	if kind := p.mysqlAdministrativeKind(verb, word, i); kind != "" {
		return kind, p.dialectTyped == dialect.MySQL
	}
	return "", false
}

// parseAdministrativeUtility keeps the text of a recognized object command.
// The forms validate the whole command while leaving future clauses available
// to callers as unchecked statements.
func (p *Parser) parseAdministrativeUtility(kind string, start, headEnd int) (ast.Statement, error) {
	p.seek(start)
	end, err := p.utilityStatementEnd()
	if err != nil {
		return nil, err
	}
	p.seek(end)
	if end <= headEnd {
		return nil, p.expectedError("arguments after " + kind)
	}
	if err := p.verbatimTailError(start, end); err != nil {
		return nil, err
	}
	return &ast.UtilityStatement{
		Kind: kind, Text: p.renderTokenRange(start, end), Pos: p.tokens[start].Start,
		Administrative: true, Unchecked: p.unchecked(kind, start, end),
	}, nil
}
