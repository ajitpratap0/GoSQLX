// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) mysqlMariaDBColumnAttribute(c *ast.ColumnConstraint, dataType string) (bool, error) {
	if p.currentToken.Token.Quote != 0 {
		return false, nil
	}
	switch p.wordAt(0) {
	case "KEY":
		c.Type = "KEY"
		p.advance()
	case "ASCII", "UNICODE", "BINARY":
		base, _, _ := strings.Cut(dataType, "(")
		switch strings.ToUpper(base) {
		case "CHAR", "CHARACTER", "VARCHAR", "CHAR VARYING", "CHARACTER VARYING",
			"NCHAR", "NVARCHAR", "NATIONAL CHAR", "NATIONAL CHARACTER", "NATIONAL VARCHAR",
			"TINYTEXT", "TEXT", "MEDIUMTEXT", "LONGTEXT", "ENUM", "SET":
		default:
			return false, nil
		}
		c.Type = p.wordAt(0)
		p.advance()
	case "COLUMN_FORMAT":
		if p.dialectTyped != dialect.MySQL {
			return false, nil
		}
		return true, p.mysqlMariaDBColumnMode(c, "FIXED", "DYNAMIC", "DEFAULT")
	case "STORAGE":
		return true, p.mysqlMariaDBColumnMode(c, "DISK", "MEMORY", "DEFAULT")
	default:
		return false, nil
	}
	return true, nil
}

func (p *Parser) mysqlMariaDBColumnMode(c *ast.ColumnConstraint, modes ...string) error {
	c.Type = p.wordAt(0)
	p.advance()
	for _, mode := range modes {
		if p.isUnquotedWord(mode) {
			c.Value = mode
			p.advance()
			return nil
		}
	}
	return p.expectedError(strings.Join(modes, ", ") + " after " + c.Type)
}

func (p *Parser) mysqlMariaDBIndexName(c *ast.TableConstraint) {
	if p.isWordToken() && !p.isUnquotedWord("USING") {
		c.IndexName = p.currentToken.Token.Value
		c.IndexNameQuote = p.currentNameQuote()
		p.advance()
	}
}

func (p *Parser) mysqlMariaDBUnnamedIndexMethod(next models.Token) bool {
	if next.Type != models.TokenTypeUsing || next.Quote != 0 || p.peekAt(3).Token.Type != models.TokenTypeLParen {
		return false
	}
	return p.peekValueIs(2, "BTREE") || p.peekValueIs(2, "HASH") || p.peekValueIs(2, "RTREE")
}
