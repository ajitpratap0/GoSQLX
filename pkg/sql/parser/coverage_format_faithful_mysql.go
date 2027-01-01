// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// Simple bare charset words remain part of the existing data type. A
// delimited name is a separate identifier, never type syntax.
func (p *Parser) bareTypeCharset(offset int) bool {
	t := p.peekAt(offset).Token
	return p.dialectAllows(dialect.MySQL, dialect.MariaDB) && t.Quote == 0 && t.Type != models.TokenTypeDoubleQuotedString && isPlainWord(t.Value)
}

func (p *Parser) startsCastCharset() bool {
	return p.isMySQLFamily() && (p.isWord("CHARSET") || p.isWord("CHARACTER") && p.peekValueIs(1, "SET"))
}

func (p *Parser) parseCastCharset(expr ast.Expression, typ string) (*ast.CastExpression, error) {
	first, _, _ := strings.Cut(typ, "(")
	if p.dataTypeWordClass(first) != typeWordChar {
		return nil, p.expectedError("character type before character set")
	}
	short := p.isWord("CHARSET")
	p.advance()
	if !short {
		p.advance()
	}
	charset, err := p.delimitedCharset()
	if err != nil {
		return nil, err
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after character set")
	}
	return &ast.CastExpression{Expr: expr, Type: typ, Charset: charset, CharsetShort: short}, nil
}

func (p *Parser) delimitedCharset() (*ast.Identifier, error) {
	if p.currentIdentQuote() != '`' || !p.isIdentifier() {
		return nil, p.expectedError("character set name")
	}
	id := &ast.Identifier{Name: p.currentToken.Token.Value, Quotes: ast.QuotedName('`'), QuoteStyle: '`', Pos: p.currentLocation()}
	p.advance()
	return id, nil
}

func (p *Parser) parseConvertUsing(args *[]ast.Expression, pos models.Location) error {
	if !p.dialectAllows(dialect.Generic, dialect.MySQL, dialect.MariaDB) || len(*args) != 1 {
		return p.expectedError(")")
	}
	p.advance() // USING
	k := &ast.KeywordArgument{Keyword: "USING", Pos: pos}
	if p.currentIdentQuote() != 0 {
		id, err := p.delimitedCharset()
		if err != nil {
			return err
		}
		k.Value = id
	} else {
		if !p.isWordToken() {
			return p.expectedError("character set name after USING")
		}
		k.TypeName = p.currentToken.Token.Value
		p.advance()
	}
	if !p.isType(models.TokenTypeRParen) {
		return p.expectedError(") after character set")
	}
	*args = append(*args, k)
	return nil
}

func (p *Parser) parseSpatialReference(c *ast.ColumnConstraint) error {
	p.advance()
	if !p.isType(models.TokenTypeNumber) || !ast.ValidSRIDLiteral(p.currentToken.Token.Value) {
		return p.expectedError("unsigned integer after SRID")
	}
	c.Type, c.Value = "SRID", p.currentToken.Token.Value
	p.advance()
	return nil
}
