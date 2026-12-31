// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// parseCoverageIdentityOptions keeps the extended spellings as fields while
// leaving the shared IDENTITY(seed, step) and legacy option parser in place.
func (p *Parser) parseCoverageIdentityOptions(c *ast.ColumnConstraint) error {
	if p.dialectTyped == dialect.Snowflake && p.coverageIdentityWords() {
		return p.parseCoverageIdentityWords(c)
	}
	var err error
	c.Args, err = p.parseIdentityOptions()
	return err
}

func (p *Parser) coverageIdentityWords() bool {
	if !p.isUnquotedWord("START") {
		return false
	}
	if p.peekValueIs(1, "WITH") || p.tokenIsEq(p.currentPos+1) {
		return true
	}
	i := 2
	if p.peekTypeAt(1) == models.TokenTypePlus || p.peekTypeAt(1) == models.TokenTypeMinus {
		i++
	}
	return p.peekValueIs(i, "INCREMENT") && (p.peekValueIs(i+1, "BY") || p.tokenIsEq(p.currentPos+i+1))
}

func (p *Parser) parseCoverageIdentityWords(c *ast.ColumnConstraint) error {
	p.advance() // START
	o := &ast.SnowflakeIdentityOptions{With: p.matchType(models.TokenTypeWith)}
	o.StartEquals = p.matchType(models.TokenTypeEq)
	var err error
	if o.Start, err = p.coverageIdentityInteger(); err != nil {
		return err
	}
	if !p.acceptWords("INCREMENT") {
		return p.expectedError("INCREMENT after identity start")
	}
	o.By = p.matchType(models.TokenTypeBy)
	o.IncrementEquals = p.matchType(models.TokenTypeEq)
	if o.Increment, err = p.coverageIdentityInteger(); err != nil {
		return err
	}
	if p.acceptWords("ORDER") {
		o.Order = "ORDER"
	} else if p.acceptWords("NOORDER") {
		o.Order = "NOORDER"
	}
	c.Expr = o
	return nil
}

func (p *Parser) coverageIdentityInteger() (string, error) {
	sign := ""
	if p.isType(models.TokenTypePlus) || p.isType(models.TokenTypeMinus) {
		sign = p.currentToken.Token.Value
		p.advance()
	}
	v := p.currentToken.Token
	if v.Type != models.TokenTypeNumber || v.Value == "" || strings.IndexFunc(v.Value, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return "", p.expectedError("integer in identity options")
	}
	p.advance()
	return sign + v.Value, nil
}

func (p *Parser) parseCoverageAddColumn(typ ast.AlterTableOpType) (*ast.ColumnDef, error) {
	guard := p.isType(models.TokenTypeIf) && p.dialectTyped == dialect.Snowflake && typ == ast.AddColumn
	if guard && !p.acceptWords("IF", "NOT", "EXISTS") {
		return nil, p.expectedError("IF NOT EXISTS")
	}
	def, err := p.parseColumnDef()
	if err != nil {
		return nil, err
	}
	def.IfNotExists = guard
	return def, nil
}

func (p *Parser) parseCoverageViewCopyGrants(s *ast.CreateMaterializedViewStatement) {
	if p.dialectTyped == dialect.Snowflake && p.peekTypeAt(2) == models.TokenTypeLParen && p.acceptWords("COPY", "GRANTS") {
		s.CopyGrantsBeforeColumns = true
	}
}

func (p *Parser) parseCoverageCopyTags(s *ast.CreateTableStatement) bool {
	if p.dialectTyped != dialect.Snowflake || s.Like == "" || !p.isUnquotedWord("COPY") || !p.peekValueIs(1, "TAGS") {
		return false
	}
	pos := p.currentLocation()
	p.advance()
	p.advance()
	s.Options = append(s.Options, ast.TableOption{Name: "COPY TAGS", Form: ast.TableOptionFlag, Pos: pos})
	return true
}

func (p *Parser) parseCoverageInlineForeignKey(c *ast.ColumnConstraint) error {
	if !p.acceptWords("FOREIGN", "KEY") || !p.isType(models.TokenTypeReferences) {
		return p.expectedError("FOREIGN KEY REFERENCES")
	}
	c.Keyword = "FOREIGN KEY"
	return nil
}

func (p *Parser) parseCoverageObjectCast(expr ast.Expression, typ string) (*ast.CastExpression, error) {
	name, _, _ := strings.Cut(typ, "(")
	if !strings.EqualFold(strings.TrimSpace(name), "OBJECT") {
		return nil, p.expectedError(") after CAST type")
	}
	var mode ast.CastObjectFields
	switch {
	case p.acceptWords("RENAME", "FIELDS"):
		mode = ast.CastRenameFields
	case p.acceptWords("ADD", "FIELDS"):
		mode = ast.CastAddFields
	default:
		return nil, p.expectedError("RENAME FIELDS, ADD FIELDS or ) after OBJECT type")
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after FIELDS")
	}
	return &ast.CastExpression{Expr: expr, Type: typ, ObjectFields: mode}, nil
}
