// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) parseSnowflakeCreateSemanticView(replace bool) (ast.Statement, error) {
	name, ok := p.decodeObjectName()
	if !ok || !p.acceptWords("TABLES") {
		return nil, p.expectedError("semantic view name followed by TABLES")
	}
	s := &ast.CreateSemanticViewStatement{Name: name, OrReplace: replace}
	var err error
	if s.Tables, err = parseSemanticList(p, p.parseSemanticTable); err != nil {
		return nil, err
	}
	if p.acceptWords("RELATIONSHIPS") {
		if s.Relationships, err = parseSemanticList(p, p.parseSemanticRelationship); err != nil {
			return nil, err
		}
	}
	for _, clause := range []struct {
		word string
		dst  *[]ast.SemanticViewMember
	}{
		{"FACTS", &s.Facts}, {"DIMENSIONS", &s.Dimensions}, {"METRICS", &s.Metrics},
	} {
		if p.acceptWords(clause.word) {
			if *clause.dst, err = parseSemanticList(p, p.parseSemanticMember); err != nil {
				return nil, err
			}
		}
	}
	if s.Comment, err = p.parseSemanticComment(); err != nil {
		return nil, err
	}
	return s, nil
}

// parseSemanticList is shared by the semantic view's nonempty clause lists.
func parseSemanticList[T any](p *Parser, item func() (T, error)) ([]T, error) {
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( before semantic view list")
	}
	var items []T
	for {
		v, err := item()
		if err != nil {
			return nil, err
		}
		items = append(items, v)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after semantic view list")
	}
	return items, nil
}

func (p *Parser) parseSemanticTable() (ast.SemanticViewTable, error) {
	var t ast.SemanticViewTable
	name, ok := p.decodeObjectName()
	if !ok {
		return t, p.expectedError("table or logical table name")
	}
	if p.matchType(models.TokenTypeAs) {
		if name.NameDots().PartCount(name.Name, name.Quote) != 1 {
			return t, p.expectedError("unqualified logical table name")
		}
		alias := name
		t.Alias = &alias
		if name, ok = p.decodeObjectName(); !ok {
			return t, p.expectedError("physical table name after AS")
		}
	}
	t.Table = name
	if p.acceptWords("PRIMARY", "KEY") {
		key, err := p.parseSemanticKey("PRIMARY KEY")
		if err != nil {
			return t, err
		}
		t.Keys = append(t.Keys, key)
	}
	for p.acceptWords("UNIQUE") {
		key, err := p.parseSemanticKey("UNIQUE")
		if err != nil {
			return t, err
		}
		t.Keys = append(t.Keys, key)
	}
	return t, p.parseSemanticAnnotations(&t.SemanticViewAnnotations)
}

func (p *Parser) parseSemanticKey(kind string) (ast.TableConstraint, error) {
	names, quotes, err := p.parseConstraintColumnListQuoted()
	return ast.TableConstraint{Type: kind, Columns: names, ColumnQuotes: quotes}, err
}

func (p *Parser) parseSemanticRelationship() (ast.SemanticViewRelationship, error) {
	var r ast.SemanticViewRelationship
	name, ok := p.decodeObjectName()
	if !ok {
		return r, p.expectedError("relationship or logical table name")
	}
	if p.matchType(models.TokenTypeAs) {
		if name.NameDots().PartCount(name.Name, name.Quote) != 1 {
			return r, p.expectedError("unqualified relationship name")
		}
		alias := name
		r.Alias = &alias
		if name, ok = p.decodeObjectName(); !ok {
			return r, p.expectedError("source logical table after AS")
		}
	}
	r.Source = name
	var err error
	if r.Columns, r.ColumnQuotes, err = p.parseConstraintColumnListQuoted(); err != nil {
		return r, err
	}
	if !p.matchType(models.TokenTypeReferences) {
		return r, p.expectedError("REFERENCES in relationship")
	}
	if name, ok = p.decodeObjectName(); !ok {
		return r, p.expectedError("target logical table")
	}
	r.Target = ast.ReferenceDefinition{Table: name.Name, TableQuote: name.Quote}
	r.Target.SetTableDots(name.NameDots())
	if p.isType(models.TokenTypeLParen) {
		r.Target.Columns, r.Target.ColumnQuotes, err = p.parseConstraintColumnListQuoted()
	}
	return r, err
}

func (p *Parser) parseSemanticMember() (ast.SemanticViewMember, error) {
	var m ast.SemanticViewMember
	name, ok := p.decodeObjectName()
	if !ok || !p.matchType(models.TokenTypeAs) {
		return m, p.expectedError("semantic member name AS expression")
	}
	m.Name = name
	var err error
	if m.Value, err = p.parseExpression(); err != nil {
		return m, err
	}
	return m, p.parseSemanticAnnotations(&m.SemanticViewAnnotations)
}

func (p *Parser) parseSemanticAnnotations(a *ast.SemanticViewAnnotations) error {
	var err error
	if p.acceptWords("WITH", "SYNONYMS") {
		if !p.matchType(models.TokenTypeEq) {
			return p.expectedError("= after WITH SYNONYMS")
		}
		if a.Synonyms, err = parseSemanticList(p, func() (ast.Expression, error) {
			return p.coverageOptionString("synonym string")
		}); err != nil {
			return err
		}
	}
	a.Comment, err = p.parseSemanticComment()
	return err
}

func (p *Parser) parseSemanticComment() (ast.Expression, error) {
	if !p.acceptWords("COMMENT") {
		return nil, nil
	}
	if !p.matchType(models.TokenTypeEq) {
		return nil, p.expectedError("= after COMMENT")
	}
	return p.coverageOptionString("comment string")
}
