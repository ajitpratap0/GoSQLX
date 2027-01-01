// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"math"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) mysqlMariaDBAlterContinues(op *ast.AlterTableOperation) bool {
	if op.Type != ast.AlterPartitioning &&
		(p.isUnquotedWord("REMOVE") && p.peekValueIs(1, "PARTITIONING") ||
			p.isType(models.TokenTypePartition) && p.peekTypeAt(1) == models.TokenTypeBy) {
		return true
	}
	if op.Type == ast.SetTableOption {
		switch p.wordAt(0) {
		case "STATS_PERSISTENT", "STATS_AUTO_RECALC", "STATS_SAMPLE_PAGES":
			return true
		}
	}
	return false
}

func (p *Parser) mysqlMariaDBAlterStatsName() string {
	if len(p.currentToken.Token.Value) < len("STATS_PERSISTENT") || !p.dialectTyped.IsMySQLFamily() {
		return ""
	}
	switch name := p.wordAt(0); name {
	case "STATS_PERSISTENT", "STATS_AUTO_RECALC", "STATS_SAMPLE_PAGES":
		return name
	}
	return ""
}

func (p *Parser) mysqlMariaDBAlterStats(op *ast.AlterTableOperation, name string) (*ast.AlterTableOperation, error) {
	option := p.mysqlMariaDBOptionHead(name, 1, true)
	switch {
	case p.isType(models.TokenTypeDefault):
		option.Value = "DEFAULT"
		p.advance()
	case name == "STATS_SAMPLE_PAGES" || p.isType(models.TokenTypeNumber) &&
		(p.currentToken.Token.Value == "0" || p.currentToken.Token.Value == "1"):
		if err := p.mysqlMariaDBOptionNumber(&option); err != nil {
			return nil, err
		}
	default:
		return nil, p.expectedError("DEFAULT, 0, or 1 after " + name)
	}
	op.Type, op.TableOption = ast.SetTableOption, &option
	return op, nil
}

func (p *Parser) mysqlMariaDBAlterAddElements(op *ast.AlterTableOperation) error {
	p.advance() // (
	for {
		if p.isTableConstraintStart() && !p.isType(models.TokenTypeLike) {
			var constraint ast.TableConstraint
			if err := p.parseTableConstraintInto(&constraint, true); err != nil {
				return err
			}
			constraint.BeforeColumn = int32(min(len(op.ColumnDefs)+1, math.MaxInt32))
			op.AddedConstraints = append(op.AddedConstraints, constraint)
		} else {
			def, err := p.parseColumnDef()
			if err != nil {
				return err
			}
			op.ColumnDefs = append(op.ColumnDefs, def)
		}
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(")")
	}
	if len(op.ColumnDefs) > 0 {
		op.ColumnDef = op.ColumnDefs[0]
	}
	op.Parenthesized = true
	return nil
}

func (p *Parser) mysqlMariaDBAlterRenameEquals(op *ast.AlterTableOperation) (*ast.AlterTableOperation, error) {
	p.advance() // =
	op.RenameEquals = true
	return p.parseAlterRenameTable(op)
}

func (p *Parser) mysqlAlterColumnVisibility(op *ast.AlterTableOperation, word string) (bool, error) {
	if p.dialectTyped != dialect.MySQL || op.Type != ast.AlterColumn {
		return false, p.expectedError("column action supported by this dialect")
	}
	sub := ast.AlterColumnSetVisible
	if word == "INVISIBLE" {
		sub = ast.AlterColumnSetInvisible
	}
	p.advance() // SET
	p.advance() // VISIBLE / INVISIBLE
	op.AlterColumnOp = &sub
	return true, nil
}
