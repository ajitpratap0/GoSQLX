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
)

// A bare column named variadic can still be an ordinary argument.
func (p *Parser) postgresVariadicAhead() bool {
	return p.peekTypeAt(1) != models.TokenTypeRParen && p.peekTypeAt(1) != models.TokenTypeComma
}

func (p *Parser) pushPostgresVariadic() error {
	pos := p.currentLocation()
	p.advance()
	value, err := p.parseExpression()
	if err != nil {
		return err
	}
	p.exprPushOutOfLine(&ast.KeywordArgument{Keyword: "VARIADIC", Value: value, Comma: true, Pos: pos})
	return nil
}

// SQL/JSON constructors have a smaller, ordered option list than JSON_QUERY.
// Do not admit wrapper and error clauses just because they share RETURNING.
func postgresConstructor(name string) bool {
	return equalsUpper(name, "JSON_OBJECT") || equalsUpper(name, "JSON_ARRAY") || equalsUpper(name, "JSON")
}

func (p *Parser) postgresEmptyConstructor(name string) bool {
	return p.IsPostgreSQL() && (equalsUpper(name, "JSON_OBJECT") || equalsUpper(name, "JSON_ARRAY")) && p.isWord("RETURNING") && p.peekTypeAt(1) != models.TokenTypeRParen
}

func (p *Parser) postgresConstructorOptions(name string, f *ast.FunctionCall) error {
	scalar := equalsUpper(name, "JSON")
	if scalar && len(f.Arguments) != 1 {
		return p.expectedError("one argument to JSON")
	}
	add := func(keyword string, n int) {
		x := f.EnsureExtras()
		x.Tail = append(x.Tail, &ast.KeywordArgument{Keyword: keyword, Pos: p.currentLocation()})
		for range n {
			p.advance()
		}
	}
	if scalar && p.isWord("FORMAT") && p.peekValueIs(1, "JSON") {
		add("FORMAT JSON", 2)
	}
	if !scalar && (p.isWord("NULL") || p.isWord("ABSENT")) && p.peekValueIs(1, "ON") && p.peekValueIs(2, "NULL") {
		add(strings.ToUpper(p.currentToken.Token.Value)+" ON NULL", 3)
	}
	if !equalsUpper(name, "JSON_ARRAY") && (p.isWord("WITH") || p.isWord("WITHOUT")) && p.peekValueIs(1, "UNIQUE") {
		kw := strings.ToUpper(p.currentToken.Token.Value) + " UNIQUE"
		if p.peekValueIs(2, "KEYS") {
			add(kw+" KEYS", 3)
		} else {
			add(kw, 2)
		}
	}
	if !scalar && p.isWord("RETURNING") {
		pos := p.currentLocation()
		p.advance()
		typ, err := p.parseDataType()
		if err != nil {
			return err
		}
		x := f.EnsureExtras()
		x.Tail = append(x.Tail, &ast.KeywordArgument{Keyword: "RETURNING", TypeName: typ, Pos: pos})
		if p.isWord("FORMAT") && p.peekValueIs(1, "JSON") {
			add("FORMAT JSON", 2)
		}
	}
	return nil
}

func (p *Parser) postgresNormalized() string {
	if p.isWord("NORMALIZED") {
		p.advance()
		return "NORMALIZED"
	}
	if p.peekValueIs(1, "NORMALIZED") {
		for _, form := range [...]string{"NFC", "NFD", "NFKC", "NFKD"} {
			if p.isWord(form) {
				p.advance()
				p.advance()
				return form + " NORMALIZED"
			}
		}
	}
	return ""
}

func (p *Parser) postgresIntervalPrecision() (ast.Expression, error) {
	p.advance()
	prec := p.currentToken.Token.Value
	if len(prec) != 1 || prec[0] < '0' || prec[0] > '6' {
		return nil, p.expectedError("interval precision from 0 to 6")
	}
	p.advance()
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance()
	if !p.isStringLiteral() {
		return nil, p.expectedError("interval literal")
	}
	v := &ast.IntervalExpression{Precision: prec, Value: p.currentToken.Token.Value}
	p.advance()
	return v, nil
}
