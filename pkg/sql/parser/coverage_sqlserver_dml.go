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

func (p *Parser) parseSQLServerTargetHints(d *ast.DMLTargetFields) error {
	p.advance() // WITH
	if !p.matchType(models.TokenTypeLParen) {
		return p.expectedError("( after WITH")
	}
	hints := &ast.SQLServerTargetHints{}
	d.SQLServerHints = hints
	for {
		hint := p.wordAt(0)
		if !ast.IsSQLServerTargetHint(hint) {
			return p.expectedError("UPDATE or DELETE table hint")
		}
		hints.Items = append(hints.Items, hint)
		p.advance()
		if p.matchType(models.TokenTypeRParen) {
			return nil
		}
		// SQL Server also reads adjacent hints, a deprecated spelling.
		p.matchType(models.TokenTypeComma)
	}
}

// parseSQLServerOutputInto parses the target of OUTPUT INTO and an optional
// second OUTPUT list, which is returned to the client.
func (p *Parser) parseSQLServerOutputInto() (*ast.OutputInto, error) {
	into := &ast.OutputInto{}
	var quote ast.NameQuote
	var dots ast.NameDots
	if p.isType(models.TokenTypePlaceholder) {
		into.Target = p.currentToken.Token.Value
		p.advance()
	} else {
		from, noted := p.currentPos, p.hasLostDelimiter
		name, q, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return nil, p.qualifiedNameError(err, "OUTPUT INTO target")
		}
		into.Target, quote = name, q
		if p.hasLostDelimiter != noted {
			dots = p.recoverNameDots(from)
		}
	}
	if p.isType(models.TokenTypeLParen) && p.peekTypeAt(1) != models.TokenTypeSelect {
		var err error
		into.Columns, err = p.parseInsertColumnList()
		if err != nil {
			return nil, err
		}
	}
	if !p.isDMLOutputKeyword() {
		return into, nil
	}
	p.advance() // OUTPUT
	returned, err := p.parseSelectColumnList()
	if err != nil {
		return nil, err
	}
	if p.isType(models.TokenTypeInto) {
		return nil, p.expectedError("no INTO on the second OUTPUT")
	}
	into.Following = &ast.OutputAfterInto{Items: returned, TargetQuote: quote, TargetDots: dots}
	return into, nil
}
