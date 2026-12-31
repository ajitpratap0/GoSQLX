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

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func assertAdministrativeUtility(t *testing.T, dialect keywords.SQLDialect, sql, kind string, unchecked bool) {
	t.Helper()
	tree, err := ParseWithDialect(sql, dialect)
	if err != nil {
		t.Fatalf("parse %q: %v", sql, err)
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		t.Fatalf("parse %q: got %d statements", sql, len(tree.Statements))
	}
	u, ok := tree.Statements[0].(*ast.UtilityStatement)
	if !ok {
		t.Fatalf("parse %q: got %T, want UtilityStatement", sql, tree.Statements[0])
	}
	if u.Kind != kind || !u.Administrative || u.Unchecked != unchecked || u.Pos.Line != 1 || u.Pos.Column != 1 || u.Text == "" {
		t.Errorf("parse %q: got %+v, want %s with Unchecked=%t", sql, u, kind, unchecked)
	}
	if got := len(tree.UncheckedStatements()); (got != 0) != unchecked {
		t.Errorf("parse %q: got %d unchecked statements, want unchecked=%t", sql, got, unchecked)
	}
}

func assertAdministrativeRejection(t *testing.T, dialect keywords.SQLDialect, sql string) {
	t.Helper()
	tree, err := ParseWithDialect(sql, dialect)
	if err == nil {
		ast.ReleaseAST(tree)
		t.Errorf("%s accepted %q", dialect, sql)
	}
}

func TestSQLServerAdministrativeStatements(t *testing.T) {
	for _, tc := range []struct {
		sql, kind string
		unchecked bool
	}{
		{"ALTER AUTHORIZATION ON SCHEMA::s TO dbo", "ALTER AUTHORIZATION", false},
		{"ALTER QUEUE dbo.q WITH ACTIVATION (DROP)", "ALTER QUEUE", false},
		{"ALTER PARTITION FUNCTION pf() MERGE RANGE (100)", "ALTER PARTITION FUNCTION", false},
		{"ALTER EVENT SESSION s ON DATABASE DROP EVENT sqlserver.error_reported", "ALTER EVENT SESSION", false},
		{"CREATE FULLTEXT CATALOG c AS DEFAULT", "CREATE FULLTEXT CATALOG", false},
		{"DROP EVENT SESSION s ON SERVER", "DROP EVENT SESSION", false},
		{"ALTER QUEUE q nonsense", "ALTER QUEUE", true},
		{"ALTER WORKLOAD GROUP g nonsense", "ALTER WORKLOAD GROUP", true},
		{"CREATE ROUTE r nonsense", "CREATE ROUTE", true},
		{"DROP DEFAULT d nonsense", "DROP DEFAULT", true},
	} {
		assertAdministrativeUtility(t, keywords.DialectSQLServer, tc.sql, tc.kind, tc.unchecked)
		assertAdministrativeRejection(t, keywords.DialectSQLite, tc.sql)
		assertAdministrativeRejection(t, keywords.DialectMySQL, tc.sql)
	}
}

func TestSQLServerAdministrativeBoundaries(t *testing.T) {
	sql := "ALTER RESOURCE GOVERNOR\nRECONFIGURE\nALTER ENDPOINT e STATE = STARTED\nSELECT 1"
	tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 3 || len(tree.UncheckedStatements()) != 0 {
		t.Fatalf("got %d statements, unchecked %v", len(tree.Statements), tree.UncheckedStatements())
	}
	for i, want := range []string{"ALTER RESOURCE GOVERNOR", "ALTER ENDPOINT", "SELECT"} {
		if got := tree.Statements[i].TokenLiteral(); got != want {
			t.Errorf("statement %d = %q, want %q", i, got, want)
		}
	}
}
