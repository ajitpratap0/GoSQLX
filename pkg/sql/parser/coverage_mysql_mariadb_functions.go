// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) mysqlMariaDBDistinctAll(name string) bool {
	return p.dialectTyped.IsMySQLFamily() && (equalsUpper(name, "AVG") || equalsUpper(name, "SUM") ||
		equalsUpper(name, "MIN") || equalsUpper(name, "MAX"))
}

func (p *Parser) mysqlMariaDBCharUsing(name string) bool {
	return len(name) == len("CHAR") && p.dialectTyped.IsMySQLFamily() && equalsUpper(name, "CHAR")
}

func (p *Parser) parseMySQLMariaDBCharUsing(call *ast.FunctionCall) error {
	arg := &ast.KeywordArgument{Keyword: "USING", Pos: p.currentLocation()}
	p.advance()
	name, err := p.mysqlMariaDBCharacterSetName()
	if err != nil {
		return err
	}
	arg.Value = name
	call.EnsureExtras().Tail = append(call.EnsureExtras().Tail, arg)
	return nil
}

func (p *Parser) mysqlMariaDBCharacterSetName() (*ast.Identifier, error) {
	if !p.isWordToken() {
		return nil, p.expectedError("character set name")
	}
	name := p.currentColumnIdent()
	p.advance()
	return name, nil
}

func (p *Parser) mysqlMariaDBCharTypeAhead() bool {
	if !p.dialectTyped.IsMySQLFamily() || !p.isUnquotedWord("CHAR") {
		return false
	}
	n := 1
	if p.peekTypeAt(n) == models.TokenTypeLParen {
		if p.peekTypeAt(2) != models.TokenTypeNumber || p.peekTypeAt(3) != models.TokenTypeRParen {
			return false
		}
		n = 4
	}
	return p.mysqlMariaDBCharsetKeywordAt(n) != ""
}

func (p *Parser) mysqlMariaDBCharsetKeywordAt(n int) string {
	switch p.wordAt(n) {
	case "CHARSET":
		return "CHARSET"
	case "CHARACTER":
		if p.wordAt(n+1) == "SET" {
			return "CHARACTER SET"
		}
	}
	return ""
}

func (p *Parser) parseMySQLMariaDBConvertCharType(args []ast.Expression) ([]ast.Expression, error) {
	p.advance() // CHAR
	typ := &ast.CharacterSetType{}
	if p.matchType(models.TokenTypeLParen) {
		if _, ok := p.isPlainIntToken(); !ok {
			return nil, p.expectedError("integer CHAR width")
		}
		typ.Width = p.currentToken.Token.Value
		p.advance()
		p.advance() // )
	}
	typ.Keyword = p.mysqlMariaDBCharsetKeywordAt(0)
	p.advance()
	if typ.Keyword == "CHARACTER SET" {
		p.advance()
	}
	var err error
	if typ.Charset, err = p.mysqlMariaDBCharacterSetName(); err != nil {
		return nil, err
	}
	return append(args, typ), nil
}

func (p *Parser) mysqlMariaDBStringPieceAt(offset int) bool {
	token := p.tokenAt(offset).Token
	return token.Type == models.TokenTypeString || token.Type == models.TokenTypeDoubleQuotedString ||
		token.Type == models.TokenTypeSingleQuotedString && token.Quote == '\''
}

func (p *Parser) mysqlMariaDBStringPieces(firstValue string, first int, prefix string) *ast.LiteralValue {
	pieces := &ast.StringPieces{Texts: []string{firstValue}}
	if p.tokens[first].Token.Type == models.TokenTypeDoubleQuotedString {
		pieces.DoubleQuoted = []bool{true}
	}
	for p.mysqlMariaDBStringPieceAt(0) {
		pieces.OnLines = pieces.OnLines || p.currentToken.Start.Line > p.tokens[p.currentPos-1].End.Line
		if p.isType(models.TokenTypeDoubleQuotedString) {
			for len(pieces.DoubleQuoted) < len(pieces.Texts) {
				pieces.DoubleQuoted = append(pieces.DoubleQuoted, false)
			}
			pieces.DoubleQuoted = append(pieces.DoubleQuoted, true)
		}
		pieces.Texts = append(pieces.Texts, p.currentToken.Token.Value)
		p.advance()
	}
	lit := p.newStringLiteralFrom(strings.Join(pieces.Texts, ""), first)
	x := lit.EnsureExtras()
	x.Prefix, x.Pieces = prefix, pieces
	return lit
}
