// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"context"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoverageMySQLMariaDBAlterTree(t *testing.T) {
	const sql = "ALTER TABLE t1; ALTER TABLE t RENAME = u; ALTER TABLE t ADD (a int, CONSTRAINT PRIMARY KEY (a), b int, KEY k (b)) REMOVE PARTITIONING; ALTER TABLE t STATS_PERSISTENT = 1, STATS_AUTO_RECALC DEFAULT"
	for _, d := range []string{"mysql", "mariadb"} {
		t.Run(d, func(t *testing.T) {
			tree, err := gosqlx.ParseTree(context.Background(), sql, gosqlx.WithDialect(d), gosqlx.WithStrict())
			if err != nil {
				t.Fatal(err)
			}
			defer tree.Release()
			stmts := tree.Raw().Statements
			if s := stmts[0].(*ast.AlterStatement); len(s.Operations) != 0 || s.Operation != nil {
				t.Fatalf("empty ALTER TABLE = %+v", s)
			}
			if op := stmts[1].(*ast.AlterStatement).Operation.(*ast.AlterTableOperation); !op.RenameEquals || op.NewTableName.Name != "u" {
				t.Fatalf("RENAME = action = %+v", op)
			}
			ops := stmts[2].(*ast.AlterStatement).Operations
			add := ops[0].(*ast.AlterTableOperation)
			if len(add.ColumnDefs) != 2 || len(add.AddedConstraints) != 2 || add.AddedConstraints[0].BeforeColumn != 2 {
				t.Fatalf("ADD elements = %+v", add)
			}
			if op := ops[1].(*ast.AlterTableOperation); op.Type != ast.AlterPartitioning || !op.NoComma {
				t.Fatalf("REMOVE PARTITIONING = %+v", op)
			}
			alter := stmts[3].(*ast.AlterStatement)
			if option := alter.Operations[1].(*ast.AlterTableOperation).TableOption; option == nil ||
				option.Name != "STATS_AUTO_RECALC" || option.Value != "DEFAULT" || option.Form != ast.TableOptionSpaced {
				t.Fatalf("STATS_AUTO_RECALC = %+v", option)
			}
		})
	}
}

func TestCoverageMySQLMariaDBAlterRejection(t *testing.T) {
	for _, sql := range []string{
		"ALTER TABLE t",
		"ALTER TABLE t RENAME = u",
		"ALTER TABLE t ADD (a int, b int, CONSTRAINT PRIMARY KEY (a), KEY k (b))",
		"ALTER TABLE t ADD COLUMN a int REMOVE PARTITIONING",
		"ALTER TABLE t STATS_AUTO_RECALC = DEFAULT",
		"ALTER TABLE t ALTER COLUMN c SET VISIBLE",
	} {
		coverageRejects(t, keywords.DialectPostgreSQL, sql)
	}
	coverageRejects(t, keywords.DialectMariaDB, "ALTER TABLE t ALTER COLUMN c SET VISIBLE")
	coverageRejects(t, keywords.DialectMariaDB, "ALTER TABLE t ALTER c SET INVISIBLE")
	coverageRejects(t, keywords.DialectMySQL, "ALTER TABLE t STATS_AUTO_RECALC = 5")
}
