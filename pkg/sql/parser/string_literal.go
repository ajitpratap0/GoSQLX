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

// newStringLiteral builds the AST node for a string literal whose decoded text
// is value. The node records whether the dialect treats a backslash as an
// ordinary character, so the formatter writes the text back under the same
// rules instead of doubling every backslash on each pass.
func (p *Parser) newStringLiteral(value string) *ast.LiteralValue {
	return p.newStringLiteralFrom(value, p.currentPos-1)
}

// newStringLiteralFrom is newStringLiteral for a literal made of the tokens
// from index first up to the one before the current token, all consumed.
func (p *Parser) newStringLiteralFrom(value string, first int) *ast.LiteralValue {
	lit := &ast.LiteralValue{Value: value, Type: "string"}
	if p.rawStringLiterals {
		lit.SetRawBackslash(true)
	} else if (p.dialectTyped == dialect.MySQL || p.dialectTyped == dialect.MariaDB) && p.sourceHadLineBreak(value, first) {
		lit.SetRawControl(true)
	} else if p.bigQueryStrings() {
		lit.SetBackslashQuote(true)
	}
	return lit
}

// mayStartPrefixedString is an inlinable screen for parsePrefixedStringLiteral:
// it is true at every token where parsePrefixedStringLiteral can succeed.
func (p *Parser) mayStartPrefixedString() bool {
	tok := &p.currentToken.Token
	switch tok.Type {
	case models.TokenTypeIdentifier:
		return len(tok.Value) >= 2 && tok.Value[0] == '_'
	case models.TokenTypeSingleQuotedString:
		return tok.Quote == 'q' || tok.Quote == 'n' || bigQueryStringIntroducer(tok.Quote) != ""
	}
	return prefixedStringTypes.has(tok.Type)
}

// prefixedStringTypes holds the token types of the string literals whose
// introducer the tokenizer has already recognised.
var prefixedStringTypes = newTokenTypeSet(models.TokenTypeNationalStringLiteral, models.TokenTypeHexStringLiteral,
	models.TokenTypeByteStringLiteral, models.TokenTypeEscapedStringLiteral)

// parsePrefixedStringLiteral parses a string literal that carries an
// introducer: N'..' (national), X'..' (hex), B'..' (bit), a PostgreSQL E'..'
// escape string and a MySQL character-set introducer such as _utf8mb4'..'.
// ok is false, with nothing consumed, when the current token starts no such
// literal.
//
// The introducer is kept in ast.LiteralExtras.Prefix so the formatter writes it
// back: dropping X or N would change the value's type, and E and q keep the
// quoting the author chose. The tokenizer has already decoded the text.
func (p *Parser) parsePrefixedStringLiteral() (expr ast.Expression, ok bool) {
	tok := p.currentToken.Token
	switch tok.Type {
	case models.TokenTypeNationalStringLiteral:
		p.advance()
		lit := p.newStringLiteral(tok.Value)
		lit.EnsureExtras().Prefix = "N"
		return lit, true
	case models.TokenTypeHexStringLiteral:
		p.advance()
		lit := p.newStringLiteral(tok.Value)
		lit.EnsureExtras().Prefix = "X"
		return lit, true
	case models.TokenTypeByteStringLiteral:
		p.advance()
		lit := p.newStringLiteral(tok.Value)
		lit.EnsureExtras().Prefix = "B"
		return lit, true
	case models.TokenTypeEscapedStringLiteral:
		p.advance()
		lit := p.newStringLiteral(tok.Value)
		lit.EnsureExtras().Prefix = "E"
		lit.SetRawBackslash(false) // an E-string is written with escapes
		return lit, true
	case models.TokenTypeSingleQuotedString:
		// Oracle q'[text]' and nq'[text]': the tokenizer marks them with
		// Quote 'q' and 'n'.
		var prefix string
		switch tok.Quote {
		case 'q':
			prefix = "q"
		case 'n':
			prefix = "nq"
		default:
			// BigQuery r'..', b'..', rb'..': marked by the introducer.
			intro := bigQueryStringIntroducer(tok.Quote)
			if intro == "" {
				return nil, false
			}
			prefix = intro
		}
		p.advance()
		lit := p.newStringLiteral(tok.Value)
		x := lit.EnsureExtras()
		x.Prefix = prefix
		x.BytesFirst = tok.Quote == 'B'
		return lit, true
	case models.TokenTypeIdentifier:
		// _charset'text': an underscore word directly followed by a string.
		if len(tok.Value) < 2 || tok.Value[0] != '_' || tok.Quote != 0 ||
			(p.dialectTyped != dialect.MySQL && p.dialectTyped != dialect.MariaDB) {
			return nil, false
		}
		next := p.peekToken()
		if next.Token.Type != models.TokenTypeSingleQuotedString {
			return p.parseIntroducedHexLiteral()
		}
		if next.Start != p.currentToken.End && !isCharsetName(tok.Value[1:]) {
			return nil, false
		}
		first := p.currentPos + 1
		p.advance() // charset name
		str := p.currentToken.Token.Value
		p.advance() // string
		var pieces []string
		onLines := false
		if p.concatsAdjacentStrings() && (p.isType(models.TokenTypeString) || p.isType(models.TokenTypeSingleQuotedString)) {
			// _binary 'a' 'b' introduces the concatenation 'ab'; the
			// pieces are kept so that formatting writes them as written.
			var sb strings.Builder
			sb.WriteString(str)
			pieces = append(pieces, str)
			for p.isType(models.TokenTypeString) || p.isType(models.TokenTypeSingleQuotedString) {
				onLines = onLines || p.currentToken.Start.Line > p.tokens[p.currentPos-1].End.Line
				sb.WriteString(p.currentToken.Token.Value)
				pieces = append(pieces, p.currentToken.Token.Value)
				p.advance()
			}
			str = sb.String()
		}
		lit := p.newStringLiteralFrom(str, first)
		x := lit.EnsureExtras()
		x.Prefix = tok.Value
		if len(pieces) > 1 {
			x.Pieces = &ast.StringPieces{Texts: pieces, OnLines: onLines}
		}
		return lit, true
	}
	return nil, false
}

// parseIntroducedHexLiteral parses a MySQL / MariaDB character-set
// introducer before a hexadecimal or bit value: _latin1 X'41', _binary 0x41,
// _binary b'1', _binary 0b101. The current token is the introducer; ok is
// false, with nothing consumed, when no such literal follows. The name must be
// a character set: both engines reject any other.
func (p *Parser) parseIntroducedHexLiteral() (expr ast.Expression, ok bool) {
	name := p.currentToken.Token.Value
	next := p.peekToken().Token
	switch next.Type {
	case models.TokenTypeHexStringLiteral, models.TokenTypeByteStringLiteral:
	case models.TokenTypeNumber:
		if len(next.Value) < 3 || next.Value[0] != '0' || next.Value[1]|0x20 != 'x' && next.Value[1] != 'b' {
			return nil, false
		}
	default:
		return nil, false
	}
	if !isCharsetName(name[1:]) {
		return nil, false
	}
	p.advance() // charset name
	var lit *ast.LiteralValue
	if next.Type == models.TokenTypeNumber {
		p.advance()
		lit = &ast.LiteralValue{Value: next.Value, Type: numericLiteralType(next.Value)}
	} else {
		e, _ := p.parsePrefixedStringLiteral()
		lit, _ = e.(*ast.LiteralValue)
	}
	lit.EnsureExtras().Charset = name
	return lit, true
}

// charsetNames holds the lower-case names of the MySQL and MariaDB character
// sets (and the aliases they accept), which can introduce a string literal
// with whitespace in between: _utf8mb4 'text', _binary 'text'. An introducer
// touching its string may carry any name (_utf8mb4'text'); with whitespace a
// name that is no character set is a column and the string its alias.
var charsetNames = map[string]struct{}{
	"armscii8": {}, "ascii": {}, "big5": {}, "binary": {}, "cp1250": {}, "cp1251": {}, "cp1256": {},
	"cp1257": {}, "cp850": {}, "cp852": {}, "cp866": {}, "cp932": {}, "dec8": {}, "eucjpms": {},
	"euckr": {}, "gb18030": {}, "gb2312": {}, "gbk": {}, "geostd8": {}, "greek": {}, "hebrew": {},
	"hp8": {}, "keybcs2": {}, "koi8r": {}, "koi8u": {}, "latin1": {}, "latin2": {}, "latin5": {},
	"latin7": {}, "macce": {}, "macroman": {}, "sjis": {}, "swe7": {}, "tis620": {}, "ucs2": {},
	"ujis": {}, "utf16": {}, "utf16le": {}, "utf32": {}, "utf8": {}, "utf8mb3": {}, "utf8mb4": {},
}

// isCharsetName reports whether name (without the leading underscore) is a
// MySQL or MariaDB character set name, in any case.
func isCharsetName(name string) bool {
	if len(name) < 3 || len(name) > 8 {
		return false
	}
	var buf [8]byte
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	_, ok := charsetNames[string(buf[:len(name)])]
	return ok
}

// sourceHadLineBreak reports whether a MySQL or MariaDB string literal made
// of the consumed tokens from index first was written with a real line break
// inside the quotes, as opposed to the \n escape. Both decode to the same text,
// so the token spans decide: only a token that crosses lines had one written
// raw. The formatter keeps each form as written (the escape is not valid under
// NO_BACKSLASH_ESCAPES, the raw break is valid with or without it).
func (p *Parser) sourceHadLineBreak(value string, first int) bool {
	if strings.IndexByte(value, '\n') < 0 {
		return false
	}
	for i := max(first, 0); i < p.currentPos && i < len(p.tokens); i++ {
		if t := &p.tokens[i]; t.End.Line > t.Start.Line {
			return true
		}
	}
	return false
}
