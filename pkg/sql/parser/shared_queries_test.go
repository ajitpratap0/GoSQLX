// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"testing"
)

func sharedSelect(t *testing.T, d keywords.SQLDialect, q string) *ast.SelectStatement {
	t.Helper()
	tree, err := ParseWithDialect(q, d)
	if err != nil {
		t.Fatal(q, err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	again, err := ParseWithDialect(tree.SQL(), d)
	if err != nil {
		t.Fatal(tree.SQL(), err)
	}
	defer ast.ReleaseAST(again)
	if tree.SQL() != again.SQL() {
		t.Fatalf("unstable %q -> %q", tree.SQL(), again.SQL())
	}
	return tree.Statements[0].(*ast.SelectStatement)
}

func TestSharedQueryJoins(t *testing.T) {
	s := sharedSelect(t, "postgresql", "SELECT * FROM (a JOIN b USING (id)) AS j(k)")
	ref := s.From[0]
	g := ast.TableRefJoinGroup(&ref)
	if g == nil || ref.Alias != "j" || !ref.AliasAS || ref.ColumnAliases.Names[0] != "k" || len(g.Children()) != 2 || g.Tables[0].Alias != "" || len(s.Joins) != 0 {
		t.Fatalf("alias scope: %+v", ref)
	}
	s = sharedSelect(t, "postgresql", "SELECT * FROM a LEFT JOIN b JOIN c ON b.id=c.id USING (x)")
	g = ast.TableRefJoinGroup(&s.Joins[0].Right)
	if len(s.Joins) != 1 || len(s.Joins[0].Using) != 1 || g == nil || g.Joins[0].Condition == nil {
		t.Fatal("wrong ON association")
	}
	s = sharedSelect(t, "sqlserver", "SELECT {fn NOW()} FROM {oj a LEFT OUTER JOIN b ON a.id=b.id}")
	if !ast.TableRefJoinGroup(&s.From[0]).ODBC || s.Columns[0].(*ast.ODBCEscape).Kind != "fn" {
		t.Fatal("missing ODBC escapes")
	}
}

func TestSharedQueryRejections(t *testing.T) {
	for _, tc := range []struct {
		d keywords.SQLDialect
		q string
	}{
		{"mysql", "SELECT * FROM (a JOIN b USING (id)) j"},
		{"sqlserver", "SELECT * FROM (a JOIN b ON a.i=b.i) AS j"},
		{"postgresql", "SELECT {fn NOW()}"},
		{"postgresql", "SELECT * FROM {oj a LEFT JOIN b ON a.id=b.id}"},
		{"postgresql", "SELECT * FROM a JOIN b JOIN c ON b.id=c.id"},
		{"sqlite", "SELECT * FROM a JOIN b JOIN c ON b.id=c.id ON a.id=b.id"},
	} {
		if tree, err := ParseWithDialect(tc.q, tc.d); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s accepted %s", tc.d, tc.q)
		}
	}
}
