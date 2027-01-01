// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) postgresColumnStorage(c *ast.ColumnConstraint) (bool, error) {
	p.advance() // STORAGE
	mode := keywordIn(p.wordAt(0), "PLAIN", "EXTERNAL", "EXTENDED", "MAIN", "DEFAULT")
	if mode == "" {
		return false, p.expectedError("PLAIN, EXTERNAL, EXTENDED, MAIN, or DEFAULT after STORAGE")
	}
	p.markPostgreSQLForm()
	c.Type, c.Value = "STORAGE", mode
	p.advance()
	return true, nil
}

// postgresOptionNumber reads a signed or non-integer storage parameter.
// Its sign belongs to the value, so the renderer writes one numeric literal.
func (p *Parser) postgresOptionNumber(opt *ast.TableOption) error {
	text := ""
	if p.isType(models.TokenTypePlus) || p.isType(models.TokenTypeMinus) {
		text = p.currentToken.Token.Value
		p.advance()
	}
	if !p.isType(models.TokenTypeNumber) {
		return p.expectedError("numeric option value")
	}
	p.markPostgreSQLForm()
	opt.ValueKind = ast.TableOptionNumeric
	opt.Value = text + p.currentToken.Token.Value
	p.advance()
	return nil
}
