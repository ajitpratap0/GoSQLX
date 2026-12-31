// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoveragePostgreSQLMergeAndAlterTree(t *testing.T) {
	tree := parseCoveragePostgres(t, `MERGE INTO ONLY (t) USING a JOIN b ON a.x = b.x ON t.a = a.a WHEN NOT MATCHED THEN INSERT (a) OVERRIDING USER VALUE VALUES (1);
ALTER TABLE t* OF s."a.b";
ALTER TABLE t NOT OF`)
	m := tree.Statements[0].(*ast.MergeStatement)
	group := ast.TableRefJoinGroup(&m.SourceTable)
	if !m.TargetTable.Only || !m.TargetTable.Modifiers.Dialect.OnlyParenthesized ||
		group == nil || !group.Unparenthesized || len(group.Joins) != 1 || group.Joins[0].Condition == nil || m.OnCondition == nil {
		t.Fatalf("MERGE = %#v, group = %#v", m, group)
	}
	if got := m.WhenClauses[0].Action.Overriding; got != ast.OverrideUser {
		t.Fatalf("OVERRIDING mode = %v", got)
	}
	a := tree.Statements[1].(*ast.AlterStatement)
	op := a.Operations[0].(*ast.AlterTableOperation)
	if !a.InheritStar || op.Type != ast.AlterTableOf || op.OfType == nil || op.OfType.Name != "s.a.b" || op.OfType.NameDots() == 0 {
		t.Fatalf("ALTER TABLE OF = %#v, operation = %#v", a, op)
	}
	op = tree.Statements[2].(*ast.AlterStatement).Operations[0].(*ast.AlterTableOperation)
	if op.Type != ast.AlterTableNotOf {
		t.Fatalf("ALTER TABLE NOT OF = %#v", op)
	}
}

func TestCoveragePostgreSQLMergeAndAlterDialects(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectGeneric, keywords.DialectMySQL, keywords.DialectSQLServer} {
		for _, sql := range []string{
			"MERGE INTO ONLY t USING u ON t.a = u.a WHEN MATCHED THEN DELETE",
			"MERGE INTO t USING a JOIN b ON a.x = b.x ON t.a = a.a WHEN MATCHED THEN DO NOTHING",
			"MERGE INTO t USING u ON t.a = u.a WHEN NOT MATCHED THEN INSERT (a) OVERRIDING USER VALUE VALUES (1)",
			"ALTER TABLE t OF ty", "ALTER TABLE t NOT OF", "ALTER TABLE t* ADD COLUMN e int4",
		} {
			if err := ValidateWithDialect(sql, d); err == nil {
				t.Errorf("%s accepted %s", d, sql)
			}
		}
	}
}
