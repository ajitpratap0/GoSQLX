// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// Called only from the BigQuery arm of warehouseStatement. Leave unrelated
// CREATE statements untouched for the regular DDL parser.
func (p *Parser) bigQueryScriptStatement() (ast.Statement, error) {
	if !p.dialectTyped.SupportsGoogleSQLScripting() {
		return nil, nil
	}
	switch {
	case p.isUnquotedWord("DECLARE"):
		return p.bigQueryDeclare()
	case p.isType(models.TokenTypeCreate):
		i := 1
		if p.wordAt(i) == "OR" && p.wordAt(i+1) == "REPLACE" {
			i += 2
		}
		if w := p.wordAt(i); w == "TEMP" || w == "TEMPORARY" {
			i++
		}
		if kind := p.wordAt(i); (kind == "FUNCTION" || kind == "PROCEDURE") && !p.legacyRoutineBody(i, kind) {
			return p.bigQueryRoutine()
		}
	}
	return nil, nil
}

// RoutineParam and VariableDecl store the spelling of a single name.
func (p *Parser) bigQueryVariableName() (string, error) {
	if !p.isIdentifier() && !p.isNonReservedKeyword() {
		return "", p.expectedError("variable name")
	}
	name := p.currentToken.Token.Value
	if q := p.currentNameQuote(); q != 0 {
		name = ast.QuoteNameWith(name, q)
	}
	p.advance()
	return name, nil
}

func (p *Parser) bigQueryDeclare() (ast.Statement, error) {
	s := &ast.DeclareStatement{BigQuery: true}
	s.Pos = p.currentLocation()
	p.advance()
	for {
		v := &ast.VariableDecl{Pos: p.currentLocation()}
		var err error
		if v.Name, err = p.bigQueryVariableName(); err != nil {
			return nil, err
		}
		s.Vars = append(s.Vars, v)
		if p.matchType(models.TokenTypeComma) {
			continue
		}
		if !p.isUnquotedWord("DEFAULT") {
			if v.DataType, err = p.parseDataType(); err != nil {
				return nil, err
			}
		}
		if p.takeWords("DEFAULT") {
			if v.Default, err = p.parseExpression(); err != nil {
				return nil, err
			}
		}
		s.End = p.tokens[p.currentPos-1].End
		return s, nil
	}
}

func (p *Parser) bigQueryRoutine() (ast.Statement, error) {
	b := &ast.BigQueryRoutine{}
	s := &ast.CreateRoutineStatement{BigQuery: b, ParamsParens: true}
	s.Pos = p.currentLocation()
	p.advance() // CREATE
	b.OrReplace = p.takeWords("OR", "REPLACE")
	if w := p.wordAt(0); w == "TEMP" || w == "TEMPORARY" {
		b.Temporary = w
		p.advance()
	}
	s.Kind = p.wordAt(0)
	if s.Kind == "PROCEDURE" && b.Temporary != "" {
		return nil, p.expectedError("FUNCTION after TEMP")
	}
	s.Keyword = s.Kind
	p.advance()
	var err error
	if !b.OrReplace {
		if b.IfNotExists, err = p.bigQueryIfNotExists(); err != nil {
			return nil, err
		}
	}
	var ok bool
	if s.Name, ok = p.decodeObjectName(); !ok {
		return nil, p.expectedError("routine name")
	}
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("parameter list")
	}
	if !p.matchType(models.TokenTypeRParen) {
		for {
			param := &ast.RoutineParam{Pos: p.currentLocation()}
			if s.Kind == "PROCEDURE" {
				switch mode := p.wordAt(0); mode {
				case "IN", "OUT", "INOUT":
					param.Mode = mode
					p.advance()
				}
			}
			if param.Name, err = p.bigQueryVariableName(); err != nil {
				return nil, err
			}
			if s.Kind == "FUNCTION" && p.takeWords("ANY", "TYPE") {
				param.DataType = "ANY TYPE"
			} else if param.DataType, err = p.parseDataType(); err != nil {
				return nil, err
			}
			s.Params = append(s.Params, param)
			if p.matchType(models.TokenTypeRParen) {
				break
			}
			if !p.matchType(models.TokenTypeComma) {
				return nil, p.expectedError("comma or )")
			}
		}
	}
	if s.Kind == "PROCEDURE" {
		if b.Options, err = p.bigQueryRoutineOptions(); err != nil {
			return nil, err
		}
		if !p.isUnquotedWord("BEGIN") {
			return nil, p.expectedError("BEGIN for procedure body")
		}
		block, err := p.bigQueryBlock("BEGIN", nil)
		if err != nil {
			return nil, err
		}
		s.Body = []ast.Statement{block}
	} else if err = p.bigQueryFunctionBody(b); err != nil {
		return nil, err
	}
	s.End = p.tokens[p.currentPos-1].End
	return s, nil
}

func (p *Parser) bigQueryRoutineOptions() ([]ast.TableOption, error) {
	if !p.takeWords("OPTIONS") {
		return nil, nil
	}
	args, err := p.parseNamedOptionArgs()
	if err != nil {
		return nil, err
	}
	return []ast.TableOption{{Name: "OPTIONS", Form: ast.TableOptionArgs, Args: args}}, nil
}

func (p *Parser) bigQueryFunctionBody(b *ast.BigQueryRoutine) error {
	var err error
	if p.takeWords("RETURNS") {
		if b.Returns, err = p.parseDataType(); err != nil {
			return err
		}
	}
	if b.Temporary == "" && b.Returns != "" && p.takeWords("REMOTE", "WITH", "CONNECTION") {
		conn, ok := p.decodeObjectName()
		if !ok {
			return p.expectedError("connection name")
		}
		b.RemoteConnection = &conn
		if !p.isUnquotedWord("OPTIONS") {
			return p.expectedError("remote function OPTIONS")
		}
		b.Options, err = p.bigQueryRoutineOptions()
		return err
	}
	switch {
	case p.takeWords("DETERMINISTIC"):
		b.Determinism = "DETERMINISTIC"
	case p.takeWords("NOT", "DETERMINISTIC"):
		b.Determinism = "NOT DETERMINISTIC"
	}
	if p.takeWords("LANGUAGE") {
		if b.Returns == "" || !p.isUnquotedWord("JS") {
			return p.expectedError("RETURNS type LANGUAGE js")
		}
		b.Language = p.currentToken.Token.Value
		p.advance()
	} else if b.Determinism != "" {
		return p.expectedError("LANGUAGE js")
	}
	if b.Options, err = p.bigQueryRoutineOptions(); err != nil {
		return err
	}
	if !p.takeWords("AS") {
		return p.expectedError("AS")
	}
	if b.Language != "" {
		if !p.isStringLiteral() {
			return p.expectedError("JavaScript string literal")
		}
		b.Expression = p.parseStringLiteralExpr()
	} else {
		if !p.matchType(models.TokenTypeLParen) {
			return p.expectedError("( before SQL function expression")
		}
		if b.Expression, err = p.parseExpression(); err != nil {
			return err
		}
		if !p.matchType(models.TokenTypeRParen) {
			return p.expectedError(") after SQL function expression")
		}
	}
	if b.Options == nil && p.isUnquotedWord("OPTIONS") {
		b.OptionsAfterBody = true
		b.Options, err = p.bigQueryRoutineOptions()
	}
	return err
}

// Don't let the catch-all CREATE parser of another engine swallow a
// GoogleSQL function. ClickHouse AS (args) -> expr has no parameter list
// before AS. PostgreSQL's language name can be user-defined.
func (p *Parser) foreignGoogleSQLFunction(offset int) bool {
	if p.dialectTyped == dialect.Unknown || p.dialectTyped.SupportsGoogleSQLScripting() {
		return false
	}
	i := p.currentPos + offset + 1
	if p.utilityWord(i) == "IF" && p.utilityWord(i+1) == "NOT" && p.utilityWord(i+2) == "EXISTS" {
		i += 3
	}
	params := p.nameEnd(i)
	if params == i || params >= len(p.tokens) || p.tokens[params].Token.Type != models.TokenTypeLParen {
		return false
	}
	end := p.groupEnd(params)
	if end < 0 {
		return false
	}
	as := p.topLevelWord(end, "AS")
	if as < 0 || as+1 >= len(p.tokens) {
		return false
	}
	if p.tokens[as+1].Token.Type == models.TokenTypeLParen {
		return true
	}
	return p.dialectTyped != dialect.PostgreSQL && as >= end+2 && p.utilityWord(as-2) == "LANGUAGE" && p.utilityWord(as-1) == "JS"
}

// The compatibility grammar also accepts foreign routines as unchecked
// units. Leave PL/SQL AS BEGIN, single-statement procedures and SQL/PSM
// RETURNS ... RETURN/BEGIN with that parser, never the checked GoogleSQL
// path. A malformed GoogleSQL expression or block still returns its error.
func (p *Parser) legacyRoutineBody(offset int, kind string) bool {
	name := p.currentPos + offset + 1
	if p.utilityWord(name) == "IF" {
		name += 3
	}
	after := p.groupEnd(p.nameEnd(name))
	if after < 0 {
		return false
	}
	if kind == "PROCEDURE" {
		switch p.utilityWord(after) {
		case "AS", "SELECT":
			return true
		}
	} else if p.utilityWord(after) == "RETURNS" {
		switch p.utilityWord(after + 2) {
		case "BEGIN", "RETURN":
			return true
		}
	}
	return false
}
