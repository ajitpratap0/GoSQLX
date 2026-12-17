// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// A typed SQL Server trigger needs the ";" exactly when its body ends with
// MERGE, as the verbatim CREATE TRIGGER did (#1047, #1049); an Oracle
// trigger is a PL/SQL unit in any case.
func TestRequiresTerminator_TypedTrigger(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
		want    bool
	}{
		{keywords.DialectSQLServer, "CREATE TRIGGER g ON t AFTER INSERT AS MERGE INTO u USING t ON u.id = t.id WHEN MATCHED THEN DELETE", true},
		{keywords.DialectSQLServer, "CREATE TRIGGER g ON t AFTER INSERT AS UPDATE u SET a = 1", false},
		{keywords.DialectPostgreSQL, "CREATE TRIGGER g BEFORE UPDATE ON t FOR EACH ROW EXECUTE FUNCTION f()", false},
		{keywords.DialectOracle, "CREATE TRIGGER g BEFORE INSERT ON t FOR EACH ROW BEGIN NULL; END;", true},
	}
	for _, tc := range tests {
		tree, err := parser.ParseWithDialect(tc.sql, tc.dialect)
		if err != nil {
			t.Fatalf("%s: %v", tc.sql, err)
		}
		stmt := tree.Statements[0]
		if _, ok := stmt.(*ast.CreateTriggerStatement); !ok {
			t.Fatalf("%s: got %T, want *ast.CreateTriggerStatement", tc.sql, stmt)
		}
		if got := formatter.RequiresTerminator(stmt, string(tc.dialect)); got != tc.want {
			t.Errorf("%s (%s): RequiresTerminator = %v, want %v", tc.sql, tc.dialect, got, tc.want)
		}
		ast.ReleaseAST(tree)
	}
}
