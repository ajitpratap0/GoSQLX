// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// Oracle MODIFY can change a default or a nullability constraint without
// restating the column's data type.
func (p *Parser) parseAlterCoverageOracleColumnDef(op *ast.AlterTableOperation) (*ast.ColumnDef, error) {
	if op.Type == ast.ModifyColumn && p.dialectTyped == dialect.Oracle {
		switch p.peekTypeAt(1) {
		case models.TokenTypeNot, models.TokenTypeNull, models.TokenTypeDefault, models.TokenTypeConstraint:
			def := &ast.ColumnDef{}
			err := p.parseColumnOrAttribute(def, true)
			return def, err
		}
	}
	return p.parseColumnDef()
}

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
