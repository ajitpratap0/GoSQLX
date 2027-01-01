// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestClickHouseAlterActions(t *testing.T) {
	for _, tc := range []struct {
		sql     string
		command ast.ClickHouseAlterCommand
		check   func(*ast.AlterTableOperation) bool
	}{
		{"ALTER TABLE t RESET SETTING max_part_loading_threads", ast.CHResetTableSetting, func(op *ast.AlterTableOperation) bool {
			return len(op.ClickHouse.Reset) == 1 && op.ClickHouse.Reset[0].Name == "max_part_loading_threads"
		}},
		{"ALTER TABLE t MODIFY COLUMN c REMOVE DEFAULT", ast.CHRemoveColumnProperty, func(op *ast.AlterTableOperation) bool {
			return op.ClickHouse.Column.Name == "c" && op.ClickHouse.Property == "DEFAULT"
		}},
		{"ALTER TABLE t MODIFY COLUMN c MODIFY SETTING min_compress_block_size = 1", ast.CHModifyColumnSetting, func(op *ast.AlterTableOperation) bool {
			s := op.ClickHouse.Settings
			return len(s) == 1 && s[0].Name == "min_compress_block_size" && s[0].Value != nil
		}},
		{"ALTER TABLE t MODIFY COLUMN IF EXISTS n.b RESET SETTINGS a, b", ast.CHResetColumnSetting, func(op *ast.AlterTableOperation) bool {
			return op.IfExists && op.ClickHouse.PluralSettings && op.ClickHouse.Column.Name == "n.b" && len(op.ClickHouse.Reset) == 2
		}},
		{"ALTER TABLE t ADD STATISTICS c TYPE tdigest", ast.CHAddStatistics, func(op *ast.AlterTableOperation) bool {
			x := op.ClickHouse
			return len(x.Columns) == 1 && x.Columns[0].Name == "c" && len(x.Statistics) == 1 && x.Statistics[0].TokenLiteral() == "tdigest"
		}},
		{"ALTER TABLE t APPLY PATCHES", ast.CHApplyPatches, func(op *ast.AlterTableOperation) bool {
			return op.PartitionMode == ast.CHPartitionValue && op.PartitionExpr == nil
		}},
		{"ALTER TABLE t APPLY PATCHES IN PARTITION ID 'abc'", ast.CHApplyPatches, func(op *ast.AlterTableOperation) bool {
			return op.PartitionMode == ast.CHPartitionID && op.PartitionExpr.(*ast.LiteralValue).Value == "abc"
		}},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree := parseClickHouseSelect(t, tc.sql)
			defer ast.ReleaseAST(tree)
			op := tree.Statements[0].(*ast.AlterStatement).Operations[0].(*ast.AlterTableOperation)
			if op.Type != ast.ClickHouseAlterTable || op.ClickHouse == nil || op.ClickHouse.Command != tc.command ||
				op.Text != "" || op.Unchecked || !tc.check(op) {
				t.Fatalf("unexpected operation: %+v", op)
			}
			if tc.command == ast.CHAddStatistics {
				// SQLite treats STATISTICS as the name of an added column with a free-form type.
				rejectClickHouseStatementElsewhere(t, tc.sql, keywords.DialectSQLite)
			} else {
				rejectClickHouseStatementElsewhere(t, tc.sql)
			}
		})
	}
}

func TestClickHouseAlterNestedColumn(t *testing.T) {
	const sql = "ALTER TABLE t ADD COLUMN IF NOT EXISTS n.b Array(UInt8) AFTER n.a"
	tree := parseClickHouseSelect(t, sql)
	defer ast.ReleaseAST(tree)
	op := tree.Statements[0].(*ast.AlterStatement).Operations[0].(*ast.AlterTableOperation)
	if op.Type != ast.AddColumn || !op.IfNotExists || op.ColumnDef.Name != "n.b" || !op.ColumnDef.NamePath ||
		op.ColumnDef.Type != "Array(UInt8)" || op.ColumnPosition.AfterPath.Name != "n.a" {
		t.Fatalf("unexpected column: %#v, position: %#v", op.ColumnDef, op.ColumnPosition)
	}
	// DuckDB also supports adding a field to a struct column.
	rejectClickHouseStatementElsewhere(t, sql, keywords.DialectDuckDB)
}
