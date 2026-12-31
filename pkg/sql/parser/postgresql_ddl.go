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

var postgresViewOptions = []optionSpec{{[]string{"WITH"}, optList}}

// PostgreSQL allows a null treatment on both column and table UNIQUE.
func (p *Parser) postgresNullTreatment() string {
	if !p.IsPostgreSQL() || !p.isWord("NULLS") {
		return ""
	}
	if p.peekValueIs(1, "NOT") && p.peekValueIs(2, "DISTINCT") {
		p.advance()
		p.advance()
		p.advance()
		return "NULLS NOT DISTINCT"
	}
	if p.peekValueIs(1, "DISTINCT") {
		p.advance()
		p.advance()
		return "NULLS DISTINCT"
	}
	return ""
}

func (p *Parser) postgresCompression(c *ast.ColumnConstraint) (bool, error) {
	p.advance()
	if !p.isWordToken() || p.currentToken.Token.Quote != 0 {
		return false, p.expectedError("compression method")
	}
	c.Type, c.Value = "COMPRESSION", p.currentToken.Token.Value
	p.advance()
	return true, nil
}

// A typed table inherits its column types. Its optional column declarations
// supply constraints and defaults, introduced by WITH OPTIONS.
func (p *Parser) postgresTypedTable(s *ast.CreateTableStatement) error {
	p.advance()
	from, noted := p.currentPos, p.hasLostDelimiter
	name, q, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return err
	}
	s.OfType, s.SourceQuote = name, q
	if p.hasLostDelimiter != noted {
		s.SetSourceDots(p.recoverNameDots(from))
	}
	if p.isType(models.TokenTypeLParen) {
		return p.parseCreateTableElements(s)
	}
	return nil
}

func (p *Parser) postgresTypedColumn(c *ast.ColumnDef) error {
	name := p.parseColumnName()
	if name == nil {
		return p.expectedError("typed table column")
	}
	c.Name, c.NameQuote = name.Name, name.Quotes
	if p.isWord("WITH") && p.peekValueIs(1, "OPTIONS") {
		p.advance()
		p.advance()
		c.WithOptions = true
	}
	for {
		var k ast.ColumnConstraint
		ok, err := p.parseColumnConstraint(&k)
		if err != nil || !ok {
			return err
		}
		c.Constraints = append(c.Constraints, k)
	}
}
