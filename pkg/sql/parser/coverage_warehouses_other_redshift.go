// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Keep the explicit AS on the relation that introduces the SUPER value.
func (p *Parser) keepRedshiftUnpivotInputAlias(ref *ast.TableReference) {
	if p.wordAt(1) == "UNPIVOT" {
		ref.AliasAS = true
	}
}

func (p *Parser) parseRedshiftUnpivotObject(ref *ast.TableReference) error {
	start := p.currentPos
	object, err := p.parseTableReference()
	if err != nil {
		return err
	}
	*ref = *object
	m := ref.EnsureModifiers()
	m.UnpivotObject = true
	if !p.isType(models.TokenTypeLBracket) {
		return nil
	}
	p.seek(start)
	path, err := p.parseIdentifierPrimary()
	if err != nil {
		return err
	}
	if !isSuperPath(path) {
		return p.expectedError("subscripted SUPER path")
	}
	if p.isType(models.TokenTypePeriod) {
		path, err = p.parseCallResultAccess(path)
		if err != nil {
			return err
		}
	}
	m.Dialect = &ast.DialectTable{Query: &ast.RedshiftUnpivotSource{Path: path}}
	return nil
}

func (p *Parser) redshiftWarehouseAlterStart(word string) bool {
	switch word {
	case "ALTER":
		switch p.wordAt(1) {
		case "DISTSTYLE", "DISTKEY", "SORTKEY":
			// A column named distkey/sortkey can still be altered with TYPE,
			// SET and other ordinary column actions.
			switch p.wordAt(2) {
			case "TYPE", "SET", "DROP", "RESET", "ENCODE":
				return false
			}
			return true
		case "COMPOUND":
			return p.wordAt(2) == "SORTKEY"
		}
	case "DROP":
		return p.wordAt(1) == "PARTITION" && p.peekTypeAt(2) == models.TokenTypeLParen ||
			p.wordAt(1) == "IF" && p.wordAt(2) == "EXISTS" && p.wordAt(3) == "PARTITION" &&
				p.peekTypeAt(4) == models.TokenTypeLParen
	}
	return false
}

func (p *Parser) parseRedshiftWarehouseAlter(op *ast.AlterTableOperation, word string) (*ast.AlterTableOperation, error) {
	p.advance()
	if word == "DROP" {
		op.Type = ast.DropExternalPartition
		op.IfExists = p.acceptWords("IF", "EXISTS")
		p.advance() // PARTITION
		var err error
		op.PartitionValues, err = p.parseWarehouseAssignments(false)
		return op, err
	}

	x := &ast.RedshiftLayoutChange{}
	op.RedshiftLayout = x
	switch p.wordAt(0) {
	case "DISTSTYLE":
		op.Type = ast.RedshiftAlterDistStyle
		p.advance()
		x.Mode = p.wordAt(0)
		switch x.Mode {
		case "AUTO", "EVEN", "ALL":
			p.advance()
			return op, nil
		case "KEY":
			p.advance()
			if !p.acceptWords("DISTKEY") {
				return nil, p.expectedError("DISTKEY after DISTSTYLE KEY")
			}
		default:
			return nil, p.expectedError("AUTO, EVEN, ALL or KEY after DISTSTYLE")
		}
	case "DISTKEY":
		op.Type = ast.RedshiftAlterDistKey
		p.advance()
	default:
		op.Type = ast.RedshiftAlterSortKey
		x.Compound = p.acceptWords("COMPOUND")
		p.advance() // SORTKEY
		return op, p.parseRedshiftSortKeys(x)
	}

	x.DistKey = p.parseColumnName()
	if x.DistKey == nil {
		return nil, p.expectedError("distribution column name")
	}
	switch strings.ToUpper(x.DistKey.Name) {
	case "TYPE", "SET", "DROP", "RESET", "ENCODE": // bare, an action on a column named distkey
		x.DistKey.Quotes = ast.QuotedName('"')
	}
	return op, nil
}

func (p *Parser) parseRedshiftSortKeys(x *ast.RedshiftLayoutChange) error {
	if !x.Compound && (p.isUnquotedWord("AUTO") || p.isUnquotedWord("NONE")) {
		x.Mode = p.wordAt(0)
		p.advance()
		return nil
	}
	if !p.matchType(models.TokenTypeLParen) {
		return p.expectedError("( before sort key columns")
	}
	for {
		column := p.parseColumnName()
		if column == nil {
			return p.expectedError("sort key column")
		}
		x.SortKeys = append(x.SortKeys, column)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after sort key columns")
	}
	return nil
}
