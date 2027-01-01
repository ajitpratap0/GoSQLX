// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// Only MODIFY may change constraints while leaving the existing type
// alone. Reuse the constraint parser for an attribute without a type.
func (p *Parser) parseAlterDefinition(action ast.AlterTableOpType) (*ast.ColumnDef, error) {
	if action == ast.ModifyColumn && p.dialectTyped == dialect.Oracle && p.peekTypeAt(1) == models.TokenTypeConstraint {
		def := &ast.ColumnDef{}
		err := p.parseColumnOrAttribute(def, true)
		return def, err
	}
	if action == ast.ModifyColumn && (p.dialectTyped == dialect.Oracle || p.isMySQLFamily()) {
		switch p.wordAt(1) {
		case "NOT", "DEFAULT", "INVISIBLE", "VISIBLE", "NULL":
			if p.dialectTyped == dialect.Oracle {
				def := &ast.ColumnDef{}
				if err := p.parseColumnOrAttribute(def, true); err != nil {
					return nil, err
				}
				return def, nil
			}
			return nil, p.expectedError("column definition with data type")
		}
	}
	return p.parseColumnDef()
}

// OLD and NEW still name ordinary columns when alone, delimited or
// qualified (e.g. OLD, OLD.c). Only a following operand starts an image.
func (p *Parser) startsReturningImage() bool {
	if !(p.isUnquotedWord("OLD") || p.isUnquotedWord("NEW")) {
		return false
	}
	switch p.peekTypeAt(1) {
	case models.TokenTypeIdentifier, models.TokenTypeDoubleQuotedString, models.TokenTypeLParen:
		return true
	}
	return false
}

func (p *Parser) parseReturningImage() (ast.Expression, error) {
	word, pos := p.wordAt(0), p.currentLocation()
	p.advance()
	value, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	return &ast.KeywordArgument{Keyword: word, Value: value, Pos: pos}, nil
}

func (p *Parser) startsSubpartition() bool {
	return p.isUnquotedWord("SUBPARTITION") && p.peekTypeAt(1) == models.TokenTypeLParen
}

func (p *Parser) parseSubpartition(ref *ast.TableReference) error {
	p.advance()
	names, err := p.parseParenthesizedWordList("subpartition name")
	if err != nil {
		return err
	}
	if len(names) != 1 {
		return p.expectedError("one subpartition name")
	}
	m := tableModifiers(ref)
	m.Partitions = names
	if m.Dialect == nil {
		m.Dialect = &ast.DialectTable{}
	}
	m.Dialect.Subpartition = true
	return nil
}
