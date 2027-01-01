// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package parser

import (
	"strconv"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) coverageShowTablesAhead() bool {
	if p.isUnquotedWord("TERSE") {
		return p.peekValueIs(1, "TABLES")
	}
	if !p.isUnquotedWord("TABLES") {
		return false
	}
	switch p.wordAt(1) {
	case "HISTORY", "LIKE", "IN", "STARTS", "LIMIT":
		return true
	}
	return false
}

func (p *Parser) parseCoverageShowTables() (ast.Statement, error) {
	// One allocation for the statement and the name of its scope.
	b := &struct {
		show  ast.SnowflakeShowTablesStatement
		scope ast.ObjectName
	}{}
	o := &b.show
	o.Pos, o.Terse = p.currentLocation(), p.acceptWords("TERSE")
	if !p.acceptWords("TABLES") {
		return nil, p.expectedError("TABLES")
	}
	o.History = p.acceptWords("HISTORY")
	var err error
	if p.acceptWords("LIKE") {
		if o.Like, err = p.coverageOptionString("pattern after LIKE"); err != nil {
			return nil, err
		}
	}
	if p.matchType(models.TokenTypeIn) {
		if err := p.parseCoverageShowScope(o, &b.scope); err != nil {
			return nil, err
		}
	}
	if p.acceptWords("STARTS", "WITH") {
		if o.StartsWith, err = p.coverageOptionString("string after STARTS WITH"); err != nil {
			return nil, err
		}
	}
	if p.matchType(models.TokenTypeLimit) {
		v := p.currentToken.Token
		if _, err := strconv.ParseUint(v.Value, 10, 64); v.Type != models.TokenTypeNumber || err != nil {
			return nil, p.expectedError("row count after LIMIT")
		}
		o.Limit = &ast.LiteralValue{Value: v.Value, Type: "int"}
		p.advance()
		if p.matchType(models.TokenTypeFrom) {
			if o.LimitFrom, err = p.coverageOptionString("string after LIMIT ... FROM"); err != nil {
				return nil, err
			}
		}
	}
	switch p.currentToken.Token.Type {
	case models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeLongArrow:
	default:
		return nil, p.expectedError("end of SHOW TABLES")
	}
	return o, nil
}

func (p *Parser) parseCoverageShowScope(o *ast.SnowflakeShowTablesStatement, scope *ast.ObjectName) error {
	switch o.Scope = p.wordAt(0); o.Scope {
	case "ACCOUNT":
		p.advance()
		return nil
	case "DATABASE", "SCHEMA", "APPLICATION":
		p.advance()
	default:
		o.Scope = "" // IN db.schema
	}
	if o.Scope == "APPLICATION" && p.acceptWords("PACKAGE") {
		o.Scope = "APPLICATION PACKAGE"
	}
	if (o.Scope == "DATABASE" || o.Scope == "SCHEMA") &&
		(p.atEnd() || p.isType(models.TokenTypeSemicolon) || p.isType(models.TokenTypeLongArrow) ||
			p.isType(models.TokenTypeLimit) || p.isUnquotedWord("STARTS") && p.peekValueIs(1, "WITH")) {
		return nil // name of the current database or schema is implicit
	}
	name, ok := p.decodeObjectName()
	if !ok {
		return p.expectedError("ACCOUNT, DATABASE, SCHEMA, APPLICATION or a name after IN")
	}
	*scope = name
	o.ScopeName = scope
	return nil
}

func (p *Parser) coverageOptionString(what string) (ast.Expression, error) {
	if !p.isStringLiteral() {
		return nil, p.expectedError(what)
	}
	return p.parseStringLiteralExpr(), nil
}
