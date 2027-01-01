// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) parseCoverageOracleBlockchainTable() (ast.Statement, error) {
	p.advance() // BLOCKCHAIN
	p.advance() // TABLE
	stmt, err := p.parseCreateTable(false)
	if err != nil {
		return nil, err
	}
	if len(stmt.Columns) == 0 || stmt.AsQuery != nil {
		return nil, p.expectedError("a blockchain table column list")
	}
	stmt.Kind = "BLOCKCHAIN"
	protection, err := p.parseCoverageOracleBlockchainOptions()
	if err != nil {
		return nil, err
	}
	stmt.Blockchain = protection
	return stmt, nil
}

func (p *Parser) parseCoverageOracleBlockchainOptions() (*ast.BlockchainTableOptions, error) {
	options := &ast.BlockchainTableOptions{}
	if !p.takeWords("NO", "DROP") {
		return nil, p.expectedError("NO DROP for a blockchain table")
	}
	var err error
	if p.takeWords("UNTIL") {
		if options.DropIdleDays, err = p.parseCoverageOracleRetentionDays(); err != nil {
			return nil, err
		}
		if !p.takeWords("IDLE") {
			return nil, p.expectedError("IDLE after NO DROP UNTIL days")
		}
	}
	if !p.takeWords("NO", "DELETE") {
		return nil, p.expectedError("NO DELETE for a blockchain table")
	}
	if p.takeWords("UNTIL") {
		if options.DeleteAfterDays, err = p.parseCoverageOracleRetentionDays(); err != nil {
			return nil, err
		}
		if !p.takeWords("AFTER", "INSERT") {
			return nil, p.expectedError("AFTER INSERT after NO DELETE UNTIL days")
		}
	}
	options.DeleteLocked = p.takeWords("LOCKED")
	if !p.takeWords("HASHING", "USING") || p.currentIdentQuote() != '"' || p.currentToken.Token.Value != "SHA2_512" {
		return nil, p.expectedError(`HASHING USING "SHA2_512"`)
	}
	options.HashAlgorithm = p.currentToken.Token.Value
	p.advance()
	if !p.takeWords("VERSION") || p.currentIdentQuote() != '"' {
		return nil, p.expectedError(`VERSION "v1" or "v2"`)
	}
	switch version := p.currentToken.Token.Value; version {
	case "v1", "v2":
		options.HashVersion = version
		p.advance()
	default:
		return nil, p.expectedError(`version "v1" or "v2"`)
	}
	return options, nil
}

func (p *Parser) parseCoverageOracleRetentionDays() (string, error) {
	if _, ok := p.isPlainIntToken(); !ok {
		return "", p.expectedError("integer retention period")
	}
	value := p.currentToken.Token.Value
	p.advance()
	if !p.takeWords("DAYS") {
		return "", p.expectedError("DAYS after retention period")
	}
	return value, nil
}

func (p *Parser) coverageOracleAutomaticListAhead() bool {
	if p.dialectTyped != dialect.Oracle || !p.isUnquotedWord("LIST") || p.peekTypeAt(1) != models.TokenTypeLParen {
		return false
	}
	for i := 3; ; i += 2 {
		switch p.peekTypeAt(i) {
		case models.TokenTypeComma:
		case models.TokenTypeRParen:
			return p.wordAt(i+1) == "AUTOMATIC"
		default:
			return false
		}
	}
}

func (p *Parser) parseCoverageOracleAutomaticList() (*ast.PartitionBy, error) {
	part, err := p.parseCoverageOraclePartitionKey()
	if err != nil {
		return nil, err
	}
	p.advance() // AUTOMATIC
	part.Automatic = true
	if p.takeWords("SUBPARTITION", "BY") {
		part.Sub, err = p.parsePartitionByMethod(true)
		if err != nil {
			return nil, err
		}
	}
	return part, nil
}

func (p *Parser) checkCoverageOracleAutomaticList(defs []ast.PartitionDefinition) error {
	if len(defs) == 0 {
		return p.expectedError("at least one partition for AUTOMATIC LIST")
	}
	for i := range defs {
		if defs[i].Type != "VALUES" {
			return p.expectedError("a VALUES list for each automatic list partition")
		}
		for _, e := range defs[i].Values {
			if id, ok := e.(*ast.Identifier); ok && id.Quotes == 0 && equalsUpper(id.Name, "DEFAULT") {
				return p.expectedError("explicit partition values with AUTOMATIC LIST")
			}
		}
	}
	return nil
}

func (p *Parser) coverageOracleAnnotationsAhead() bool {
	return p.dialectTyped == dialect.Oracle && p.peekTypeAt(1) == models.TokenTypeLParen &&
		p.isUnquotedWord("ANNOTATIONS")
}

func (p *Parser) parseCoverageOracleAnnotations() (*ast.AnnotationsClause, error) {
	p.advance() // ANNOTATIONS
	p.advance() // (
	list := &ast.AnnotationsClause{}
	for {
		if !p.isIdentifier() && !p.isNonReservedKeyword() {
			return nil, p.expectedError("annotation name")
		}
		id := p.parseCoverageOracleIdentifier()
		annotation := ast.Annotation{Name: ast.Ident{Name: id.Name, Quote: id.Quotes}}
		if p.isStringLiteral() {
			annotation.Value = p.parseStringLiteralExpr()
		}
		list.Entries = append(list.Entries, annotation)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after annotations")
	}
	return list, nil
}

func (p *Parser) parseCoverageOracleAnnotationOption() (ast.TableOption, error) {
	opt := ast.TableOption{Name: "ANNOTATIONS", Form: ast.TableOptionExpression, Pos: p.currentLocation()}
	list, err := p.parseCoverageOracleAnnotations()
	if err == nil {
		opt.Args = []ast.Expression{list}
	}
	return opt, err
}

func (p *Parser) parseCoverageOracleColumnAnnotations(c *ast.ColumnConstraint) (bool, error) {
	list, err := p.parseCoverageOracleAnnotations()
	if err != nil {
		return false, err
	}
	c.Type, c.Expr = "ANNOTATIONS", list
	return true, nil
}
