// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Keep unannotated types on the existing type parser and AST representation.
func (p *Parser) bigQueryAnnotatedColumnTypeAhead() bool {
	if !p.isUnquotedWord("ARRAY") && !p.isUnquotedWord("STRUCT") {
		return false
	}
	depth := 1
	for i := p.currentPos + 2; i < len(p.tokens) && depth > 0; i++ {
		t := &p.tokens[i].Token
		switch t.Type {
		case models.TokenTypeLt:
			depth++
		case models.TokenTypeGt:
			depth--
		case models.TokenTypeShiftRight:
			depth -= 2
		case models.TokenTypeEOF, models.TokenTypeSemicolon:
			return false
		case models.TokenTypeNot:
			if i+1 < len(p.tokens) && p.tokens[i+1].Token.Type == models.TokenTypeNull {
				return true
			}
		case models.TokenTypeCollate:
			return true
		case models.TokenTypeIdentifier:
			if t.Quote == 0 && equalsUpper(t.Value, "OPTIONS") && i+1 < len(p.tokens) &&
				p.tokens[i+1].Token.Type == models.TokenTypeLParen {
				return true
			}
		}
	}
	return false
}

func (p *Parser) parseBigQueryAnnotatedColumnType(col *ast.ColumnDef) error {
	typ, shared, err := p.parseBigQueryColumnTypeNode()
	if err != nil {
		return err
	}
	if shared {
		return p.expectedError("only one > to end the type")
	}
	col.Constraints = append(col.Constraints, ast.ColumnConstraint{Type: ast.BigQueryColumnTypeClause, Expr: typ})
	return nil
}

// shared reports that the consumed >> also closed the enclosing type.
func (p *Parser) parseBigQueryColumnTypeNode() (typ *ast.BigQueryColumnType, shared bool, err error) {
	if err := p.enterRecursion(); err != nil {
		p.leaveRecursion()
		return nil, false, err
	}
	defer p.leaveRecursion()
	if !p.isBigQueryTypeWord() {
		return nil, false, p.expectedError("data type")
	}
	typ = &ast.BigQueryColumnType{Name: p.currentToken.Token.Value, NameQuote: p.currentNameQuote()}
	p.advance()
	switch p.currentToken.Token.Type {
	case models.TokenTypeLt:
		p.advance()
		switch strings.ToUpper(typ.Name) {
		case "STRUCT":
			if shared, err = p.parseBigQueryStructFields(typ); err != nil || shared {
				return typ, false, err
			}
		case "ARRAY", "RANGE":
			typ.Element, shared, err = p.parseBigQueryColumnTypeNode()
			if err != nil || shared {
				return typ, false, err
			}
		default:
			return nil, false, p.expectedError("ARRAY, RANGE or STRUCT with angle brackets")
		}
		switch p.currentToken.Token.Type {
		case models.TokenTypeGt:
			p.advance()
		case models.TokenTypeShiftRight:
			p.advance()
			shared = true
		default:
			return nil, false, p.expectedError("> after data type")
		}
	case models.TokenTypeLParen:
		p.advance()
		for {
			if !p.isNumericLiteral() {
				return nil, false, p.expectedError("numeric type parameter")
			}
			param, err := p.parsePrimaryExpression()
			if err != nil {
				return nil, false, err
			}
			typ.Parameters = append(typ.Parameters, param)
			if !p.matchType(models.TokenTypeComma) {
				break
			}
		}
		if !p.matchType(models.TokenTypeRParen) {
			return nil, false, p.expectedError(") after data type parameters")
		}
	}
	return typ, shared, nil
}

func (p *Parser) parseBigQueryStructFields(typ *ast.BigQueryColumnType) (shared bool, err error) {
	for {
		field := ast.BigQueryStructField{}
		if p.isBigQueryTypeWord() && p.peekIsBigQueryTypeWord() &&
			!p.peekValueIs(1, "NOT") && !p.peekValueIs(1, "OPTIONS") && !p.peekValueIs(1, "COLLATE") {
			field.Name = p.currentColumnIdent()
			p.advance()
		}
		ft, shared, err := p.parseBigQueryColumnTypeNode()
		if err != nil {
			return false, err
		}
		field.Type = ft
		if !shared {
			if err := p.parseBigQueryStructFieldAnnotations(&field); err != nil {
				return false, err
			}
		}
		typ.Fields = append(typ.Fields, field)
		if shared || !p.matchType(models.TokenTypeComma) {
			return shared, nil
		}
	}
}

func (p *Parser) parseBigQueryStructFieldAnnotations(field *ast.BigQueryStructField) error {
	field.NotNull = p.acceptWords("NOT", "NULL")
	if p.matchType(models.TokenTypeCollate) {
		if !p.isStringLiteral() {
			return p.expectedError("collation string")
		}
		field.Collation = p.newStringLiteral(p.parseStringLiteral())
	}
	if !p.acceptWords("OPTIONS") {
		return nil
	}
	if !p.isType(models.TokenTypeLParen) {
		return p.expectedError("( after OPTIONS")
	}
	var err error
	field.Options, err = p.parseNamedOptionArgs()
	return err
}
