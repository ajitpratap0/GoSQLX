// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) coverageOraclePartitionAhead() bool {
	switch p.peekTypeAt(1) {
	case models.TokenTypeLParen, models.TokenTypeFor:
		return p.currentToken.Token.Type == models.TokenTypePartition || p.isUnquotedWord("SUBPARTITION")
	}
	return false
}

func (p *Parser) parseCoverageOraclePartition() (*ast.PartitionExtension, error) {
	part := &ast.PartitionExtension{Subpartition: p.isUnquotedWord("SUBPARTITION")}
	p.advance()
	if p.matchType(models.TokenTypeFor) {
		values, err := p.parseParenExprList()
		if err != nil {
			return nil, err
		}
		part.ForValues = values
		return part, nil
	}
	if !p.matchType(models.TokenTypeLParen) || !p.isIdentifier() {
		return nil, p.expectedError("(partition name)")
	}
	part.Name = p.parseCoverageOracleIdentifier()
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after partition name")
	}
	return part, nil
}

func (p *Parser) parseCoverageOracleInsertPartition(stmt *ast.InsertStatement) error {
	part, err := p.parseCoverageOraclePartition()
	if err == nil {
		stmt.EnsureExtras().OraclePartition = part
	}
	return err
}

func (p *Parser) parseCoverageOracleDMLPartition(extras *ast.DMLTargetFields) error {
	part, err := p.parseCoverageOraclePartition()
	if err == nil {
		extras.OraclePartition = part
	}
	return err
}
