// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) parseCoverageOracleRenamePartition(op *ast.AlterTableOperation, kind string) (*ast.AlterTableOperation, error) {
	op.Type, op.Keyword = ast.RenamePartition, kind
	p.advance() // PARTITION or SUBPARTITION
	if p.matchType(models.TokenTypeFor) {
		values, err := p.parseParenExprList()
		if err != nil {
			return nil, err
		}
		op.PartitionValues = values
	} else {
		if !p.isIdentifier() {
			return nil, p.expectedError("partition name or FOR (key values)")
		}
		id := p.parseColumnName()
		op.OldName = &ast.Ident{Name: id.Name, Quote: id.Quotes}
	}
	if !p.matchType(models.TokenTypeTo) || !p.isIdentifier() {
		return nil, p.expectedError("TO followed by a partition name")
	}
	id := p.parseColumnName()
	op.NewName = &ast.Ident{Name: id.Name, Quote: id.Quotes}
	return op, nil
}
