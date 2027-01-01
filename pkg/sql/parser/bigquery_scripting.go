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
		// Preserve the existing handling of PL/SQL, cursors and @variables.
		if p.peekTypeAt(1) == models.TokenTypePlaceholder || p.peekTypeAt(3) == models.TokenTypeAssignment || p.wordAt(1) == "CURSOR" || p.wordAt(2) == "CURSOR" {
			return nil, nil
		}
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
	if !p.isIdentifier() && !p.isNonReservedKeyword() && !p.sharedColumnWord() {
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
			if v.DataType, err = p.bigQueryScriptType(); err != nil {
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
			} else if param.DataType, err = p.bigQueryScriptType(); err != nil {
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
		if b.Returns, err = p.bigQueryScriptType(); err != nil {
			return err
		}
	}
	if b.Temporary == "" && b.Returns != "" && p.takeWords("REMOTE", "WITH", "CONNECTION") {
		if b.RemoteConnection, err = p.bigQueryConnectionName(); err != nil {
			return err
		}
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
		python := p.isUnquotedWord("PYTHON")
		if b.Returns == "" || !python && !p.isUnquotedWord("JS") {
			return p.expectedError("RETURNS type LANGUAGE js or python")
		}
		b.Language = p.currentToken.Token.Value
		p.advance()
		if python && p.takeWords("WITH", "CONNECTION") {
			if b.RemoteConnection, err = p.bigQueryConnectionName(); err != nil {
				return err
			}
		}
	} else if b.Determinism != "" {
		return p.expectedError("LANGUAGE js or python")
	}
	if b.Options, err = p.bigQueryRoutineOptions(); err != nil {
		return err
	}
	if !p.takeWords("AS") {
		return p.expectedError("AS")
	}
	if b.Language != "" {
		if b.Expression, err = p.bigQueryScriptString("string literal with the function's code"); err != nil {
			return err
		}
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

func (p *Parser) bigQueryConnectionName() (*ast.ObjectName, error) {
	conn, ok := p.decodeObjectName()
	if !ok {
		return nil, p.expectedError("connection name")
	}
	return &conn, nil
}

// Raw strings are common for multi-line code. Keep the introducer
// and decoded value on a normal literal so later edits render correctly.
func (p *Parser) bigQueryScriptString(want string) (ast.Expression, error) {
	if p.isStringLiteral() {
		switch bigQueryStringIntroducer(p.currentToken.Token.Quote) {
		case "":
			value, first := p.currentToken.Token.Value, p.currentPos
			p.advance()
			return p.stringPieces(value, first), nil // 'return ' 'x;'
		case "r":
			if lit, ok := p.parsePrefixedStringLiteral(); ok {
				return lit, nil
			}
		}
	}
	return nil, p.expectedError(want)
}

// Don't let the catch-all CREATE parser of another engine swallow a
// GoogleSQL function. ClickHouse AS (args) -> expr has no parameter list
// before AS. PostgreSQL's language name can be user-defined.
func (p *Parser) foreignGoogleSQLFunction(offset int) bool {
	if p.anyEngine() || p.dialectTyped.SupportsGoogleSQLScripting() {
		return false
	}
	end := p.routineParamsEnd(p.currentPos + offset + 1)
	if end < 0 {
		return false
	}
	i := p.afterFunctionReturns(end)
	if p.utilityWord(i) == "NOT" && p.utilityWord(i+1) == "DETERMINISTIC" {
		i++
	}
	if p.utilityWord(i) == "DETERMINISTIC" {
		i++
	}
	switch p.utilityWord(i) {
	case "LANGUAGE":
		return p.utilityWord(i+1) == "JS" && (p.dialectTyped != dialect.PostgreSQL || p.wordAt(offset-1) == "TEMP" || p.wordAt(offset-1) == "TEMPORARY")
	case "REMOTE":
		return p.utilityWord(i+1) == "WITH" && p.utilityWord(i+2) == "CONNECTION"
	case "OPTIONS":
		i = p.groupEnd(i + 1)
	}
	return p.utilityWord(i) == "AS" && i+1 < len(p.tokens) && p.tokens[i+1].Token.Type == models.TokenTypeLParen
}

// Inspect only the header. A RETURN query may have its own AS (e.g. a CTE).
func (p *Parser) afterFunctionReturns(i int) int {
	if p.utilityWord(i) != "RETURNS" {
		return i
	}
	i += 2
	if i >= len(p.tokens) {
		return i
	}
	switch p.tokens[i].Token.Type {
	case models.TokenTypeLParen:
		return p.groupEnd(i)
	case models.TokenTypeLt:
		depth := 0
		for ; i < len(p.tokens); i++ {
			switch p.tokens[i].Token.Type {
			case models.TokenTypeLt:
				depth++
			case models.TokenTypeGt:
				depth--
			case models.TokenTypeShiftRight:
				depth -= 2
			case models.TokenTypeSemicolon:
				return -1
			}
			if depth <= 0 {
				return i + 1
			}
		}
	}
	return i
}

// Leave unrelated foreign routine grammars to the existing unchecked
// compatibility parser. Never fall back after a GoogleSQL body starts.
func (p *Parser) legacyRoutineBody(offset int, kind string) bool {
	name := p.currentPos + offset + 1
	if p.utilityWord(name) == "IF" {
		name += 3
	}
	params := p.nameEnd(name)
	after := p.groupEnd(params)
	if after < 0 {
		return p.utilityWord(params) == "AS" || params < len(p.tokens) && p.tokens[params].Token.Type == models.TokenTypePlaceholder
	}
	if kind == "PROCEDURE" {
		switch p.utilityWord(after) {
		case "AS", "IS", "SELECT", "UPDATE", "INSERT", "DELETE",
			"EXTERNAL", "WITH", "LANGUAGE": // Spark procedures
			return true
		case "OPTIONS":
			end := p.groupEnd(after + 1)
			return end >= 0 && p.utilityWord(end) == "LANGUAGE"
		}
		return false
	}
	if p.utilityWord(after) == "RETURN" { // PL/SQL
		return true
	}
	if p.utilityWord(after) != "RETURNS" {
		return false
	}
	i := p.afterFunctionReturns(after)
	if p.utilityWord(i) == "DETERMINISTIC" {
		i++
	}
	switch p.utilityWord(i) {
	case "BEGIN", "RETURN":
		return true
	case "LANGUAGE":
		return p.utilityWord(i+1) == "SQL"
	case "AS":
		return p.utilityWord(i+1) == "BEGIN" || p.utilityWord(i+1) == "RETURN" || i+1 < len(p.tokens) && p.tokens[i+1].Token.Type == models.TokenTypeDollarQuotedString
	}
	return false
}

// DuckDB allows typed macros spelled CREATE FUNCTION ... AS (expr).
// Only defer to the foreign function check for non-macro clauses.
func (p *Parser) duckDBMacroKind(word string, offset int) string {
	if word == "FUNCTION" {
		name := p.currentPos + offset + 1
		if end := p.routineParamsEnd(name); end >= 0 {
			switch p.utilityWord(end) {
			case "RETURNS", "OPTIONS", "LANGUAGE":
				return ""
			}
			for i := name; i < end; i++ {
				if p.utilityWord(i) == "ANY" && p.utilityWord(i+1) == "TYPE" {
					return ""
				}
			}
		}
	}
	return "MACRO"
}

// A parameter list followed immediately by BEGIN is also a MySQL/MariaDB
// procedure. Other engines require AS, IS, LANGUAGE or BEGIN ATOMIC.
func (p *Parser) foreignGoogleSQLProcedure(offset int) bool {
	switch p.dialectTyped {
	case dialect.Unknown, dialect.Generic, dialect.BigQuery, dialect.MySQL, dialect.MariaDB:
		return false
	}
	end := p.routineParamsEnd(p.currentPos + offset + 1)
	if end < 0 {
		return false
	}
	if p.utilityWord(end) == "OPTIONS" {
		end = p.groupEnd(end + 1)
		if end < 0 {
			return false
		}
	}
	return p.utilityWord(end) == "BEGIN" && p.utilityWord(end+1) != "ATOMIC"
}

// Leave anonymous blocks and cursor declarations to their own grammars.
// Neither a comma before the type nor DEFAULT in a bare variable declaration
// is part of the other engines' top-level DECLARE syntax.
func (p *Parser) foreignGoogleSQLDeclare(start, end int) bool {
	if p.anyEngine() || p.dialectTyped.SupportsGoogleSQLScripting() || end <= start+2 || !p.isIdentifierAt(start+1) {
		return false
	}
	if p.tokens[start+2].Token.Type != models.TokenTypeComma && p.utilityWord(start+2) != "DEFAULT" && p.utilityWord(start+3) != "DEFAULT" {
		return false
	}
	for i := start + 2; i < end; i++ {
		if p.utilityWord(i) == "BEGIN" || p.utilityWord(i) == "CURSOR" {
			return false
		}
	}
	return true
}

func (p *Parser) routineParamsEnd(name int) int {
	if p.utilityWord(name) == "IF" && p.utilityWord(name+1) == "NOT" && p.utilityWord(name+2) == "EXISTS" {
		name += 3
	}
	return p.groupEnd(p.nameEnd(name))
}

func (p *Parser) bigQueryScriptType() (string, error) {
	if !p.takeWords("RANGE") {
		return p.parseDataType()
	}
	if !p.matchType(models.TokenTypeLt) {
		return "", p.expectedError("< after RANGE")
	}
	element := keywordIn(p.wordAt(0), "DATE", "DATETIME", "TIMESTAMP")
	if element == "" {
		return "", p.expectedError("DATE, DATETIME or TIMESTAMP")
	}
	p.advance()
	if !p.matchType(models.TokenTypeGt) {
		return "", p.expectedError("> after range type")
	}
	return "RANGE<" + element + ">", nil
}
