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

// These special forms share the ordinary KeywordArgument representation.
// Check the leading letter before looking for a function name.
const (
	formXMLRoot specialForm = formTreat + 1 + iota
	formXMLParse
	formXMLSerialize
	formXMLPI
	formOracleConversion
	formValidateConversion
)

func (p *Parser) jsonXMLForm(name string) specialForm {
	switch name[0] | 32 {
	case 'x':
		if p.dialectTyped != dialect.PostgreSQL && p.dialectTyped != dialect.Oracle {
			return formNone
		}
		if at := p.currentPos - 2; at >= 0 && p.tokens[at].Token.Quote != 0 {
			return formNone // "xmlparse"(a) calls a user's function
		}
		switch {
		case equalsUpper(name, "XMLROOT"):
			return formXMLRoot
		case equalsUpper(name, "XMLPARSE"):
			return formXMLParse
		case equalsUpper(name, "XMLSERIALIZE"):
			return formXMLSerialize
		case equalsUpper(name, "XMLPI"):
			return formXMLPI
		}
	case 'v':
		if p.dialectTyped == dialect.Oracle && equalsUpper(name, "VALIDATE_CONVERSION") {
			return formValidateConversion
		}
	case 't':
		if p.dialectTyped == dialect.Oracle && name[2] == '_' {
			switch strings.ToUpper(name) {
			case "TO_NUMBER", "TO_DATE", "TO_TIMESTAMP", "TO_TIMESTAMP_TZ", "TO_BINARY_FLOAT", "TO_BINARY_DOUBLE", "TO_DSINTERVAL", "TO_YMINTERVAL":
				return formOracleConversion
			}
		}
	}
	return formNone
}

func (p *Parser) parseXMLConversionArgs(form specialForm) ([]ast.Expression, error) {
	var args []ast.Expression
	var err error
	switch form {
	case formXMLPI:
		if !p.isWord("NAME") && !(p.IsOracle() && p.isWord("EVALNAME")) {
			return nil, p.expectedError("NAME in XMLPI")
		}
		if p.peekTypeAt(1) == models.TokenTypeComma || p.peekTypeAt(1) == models.TokenTypeRParen {
			return nil, p.expectedError("XMLPI target")
		}
		name, err := p.parseXMLElementName()
		if err != nil {
			return nil, err
		}
		args = append(args, name)
		if p.matchType(models.TokenTypeComma) {
			v, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			args = append(args, v)
		}
	case formXMLRoot:
		args, err = p.parseXMLRoot()
	case formXMLParse, formXMLSerialize:
		args, err = p.parseXMLDocument(form)
	default:
		args, err = p.oracleConversion(form)
	}
	if err != nil {
		return nil, err
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after function arguments")
	}
	return args, nil
}

func (p *Parser) parseXMLRoot() ([]ast.Expression, error) {
	value, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	if !p.matchType(models.TokenTypeComma) {
		return nil, p.expectedError(", VERSION in XMLROOT")
	}
	version := &ast.KeywordArgument{Keyword: "VERSION", Comma: true, Pos: p.currentLocation()}
	if !p.takeWords("VERSION") {
		return nil, p.expectedError("VERSION")
	}
	if p.takeWords("NO", "VALUE") {
		version.Keyword = "VERSION NO VALUE"
	} else if version.Value, err = p.parseExpression(); err != nil {
		return nil, err
	}
	args := []ast.Expression{value, version}
	if p.matchType(models.TokenTypeComma) {
		standalone := &ast.KeywordArgument{Comma: true, Pos: p.currentLocation()}
		switch {
		case p.takeWords("STANDALONE", "NO", "VALUE"):
			standalone.Keyword = "STANDALONE NO VALUE"
		case p.takeWords("STANDALONE", "YES"):
			standalone.Keyword = "STANDALONE YES"
		case p.takeWords("STANDALONE", "NO"):
			standalone.Keyword = "STANDALONE NO"
		default:
			return nil, p.expectedError("STANDALONE YES, NO or NO VALUE")
		}
		args = append(args, standalone)
	}
	return args, nil
}

func (p *Parser) parseXMLDocument(form specialForm) ([]ast.Expression, error) {
	mode := p.wordAt(0)
	if mode != "DOCUMENT" && mode != "CONTENT" {
		return nil, p.expectedError("DOCUMENT or CONTENT")
	}
	pos := p.currentLocation()
	p.advance()
	value, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	args := []ast.Expression{&ast.KeywordArgument{Keyword: mode, Value: value, Pos: pos}}
	if form == formXMLParse {
		if p.IsPostgreSQL() {
			args = p.xmlOption(args, "PRESERVE WHITESPACE", "STRIP WHITESPACE")
		} else {
			args = p.xmlOption(args, "WELLFORMED")
		}
		return args, nil
	}
	pos = p.currentLocation()
	if p.matchType(models.TokenTypeAs) {
		typ, err := p.parseDataType()
		if err != nil {
			return nil, err
		}
		args = append(args, &ast.KeywordArgument{Keyword: "AS", TypeName: typ, Pos: pos})
	} else if p.IsPostgreSQL() {
		return nil, p.expectedError("AS type in XMLSERIALIZE")
	}
	if p.IsOracle() {
		for _, kw := range [...]string{"ENCODING", "VERSION"} {
			pos = p.currentLocation()
			if p.takeWords(kw) {
				v, err := p.parseExpression()
				if err != nil {
					return nil, err
				}
				args = append(args, &ast.KeywordArgument{Keyword: kw, Value: v, Pos: pos})
			}
		}
	}
	pos = p.currentLocation()
	if p.takeWords("INDENT") {
		args = append(args, &ast.KeywordArgument{Keyword: "INDENT", Pos: pos})
		pos = p.currentLocation()
		if p.IsOracle() && p.takeWords("SIZE") {
			if !p.matchType(models.TokenTypeEq) || !p.isType(models.TokenTypeNumber) {
				return nil, p.expectedError("= number after SIZE")
			}
			size, err := p.parseNumericLit()
			if err != nil {
				return nil, err
			}
			args = append(args, &ast.KeywordArgument{Keyword: "SIZE =", Value: size, Pos: pos})
		}
	} else {
		args = p.xmlOption(args, "NO INDENT")
	}
	if p.IsOracle() {
		args = p.xmlOption(args, "SHOW DEFAULTS", "HIDE DEFAULTS")
	}
	return args, nil
}

func (p *Parser) xmlOption(args []ast.Expression, choices ...string) []ast.Expression {
	pos := p.currentLocation()
	for _, kw := range choices {
		if p.takeWords(strings.Fields(kw)...) {
			return append(args, &ast.KeywordArgument{Keyword: kw, Pos: pos})
		}
	}
	return args
}

func (p *Parser) oracleConversion(form specialForm) ([]ast.Expression, error) {
	v, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	args := []ast.Expression{v}
	pos := p.currentLocation()
	if form == formValidateConversion {
		if !p.matchType(models.TokenTypeAs) {
			return nil, p.expectedError("AS type in VALIDATE_CONVERSION")
		}
		typ, err := p.oracleConversionType()
		if err != nil {
			return nil, err
		}
		args = append(args, &ast.KeywordArgument{Keyword: "AS", TypeName: typ, Pos: pos})
	} else if p.takeWords("DEFAULT") {
		fallback, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		args = append(args, &ast.KeywordArgument{Keyword: "DEFAULT", Value: fallback, Pos: pos})
		pos = p.currentLocation()
		if !p.takeWords("ON", "CONVERSION", "ERROR") {
			return nil, p.expectedError("ON CONVERSION ERROR")
		}
		args = append(args, &ast.KeywordArgument{Keyword: "ON CONVERSION ERROR", Pos: pos})
	}
	for p.matchType(models.TokenTypeComma) {
		v, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		args = append(args, v)
	}
	return args, nil
}

func (p *Parser) postgresXMLPredicate() string {
	if p.takeWords("DOCUMENT") {
		return "DOCUMENT"
	}
	return p.postgresNormalized()
}

// The interval qualifiers belong to the target type. They are also
// accepted by VALIDATE_CONVERSION without a format model.
func (p *Parser) oracleConversionType() (string, error) {
	if p.isWord("INTERVAL") {
		typ, err := p.parseColumnType()
		if err != nil {
			return "", err
		}
		switch strings.ToUpper(typ) {
		case "INTERVAL DAY TO SECOND", "INTERVAL YEAR TO MONTH":
			return typ, nil
		}
		return "", p.expectedError("INTERVAL DAY TO SECOND or INTERVAL YEAR TO MONTH")
	}
	typ, err := p.parseDataType()
	if err != nil {
		return "", err
	}
	base, _, _ := strings.Cut(typ, "(")
	switch strings.ToUpper(base) {
	case "NUMBER", "BINARY_FLOAT", "BINARY_DOUBLE", "DATE", "TIMESTAMP", "TIMESTAMP WITH TIME ZONE", "TIMESTAMP WITH LOCAL TIME ZONE":
		return typ, nil
	}
	return "", p.expectedError("VALIDATE_CONVERSION target type")
}
