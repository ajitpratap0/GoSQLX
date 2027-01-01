// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strconv"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Only a key part beginning with a column and a single numeric argument
// denotes a prefix. An expression key starts with its own parentheses.
func (p *Parser) startsPrefixLength() bool {
	return p.isMySQLFamily() && p.peekTypeAt(1) == models.TokenTypeLParen &&
		p.peekTypeAt(2) == models.TokenTypeNumber && p.peekTypeAt(3) == models.TokenTypeRParen &&
		(p.isIdentifier() || p.isNonReservedKeyword())
}

func (p *Parser) parseIndexPrefix(col *ast.IndexColumn) error {
	col.Column, col.ColumnQuote = p.currentToken.Token.Value, p.aliasNameQuote()
	p.advance()
	p.advance()
	n, err := strconv.ParseUint(p.currentToken.Token.Value, 10, 32)
	if err != nil || n == 0 {
		return p.expectedError("positive index prefix length")
	}
	col.PrefixLength = uint32(n)
	p.advance()
	p.advance()
	return nil
}
