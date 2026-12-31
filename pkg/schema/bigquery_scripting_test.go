// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestGoogleSQLScriptLineage(t *testing.T) {
	cat := columnLineageCatalog(t)
	for _, sql := range []string{
		"CREATE PROCEDURE d.p() BEGIN SELECT total FROM orders; END",
		"CREATE TEMP FUNCTION f() AS ((SELECT total FROM orders))",
		"DECLARE v DEFAULT (SELECT total FROM orders)",
		"BEGIN IF TRUE THEN SELECT total FROM orders; END IF; END",
		"FOR r IN (SELECT total FROM orders) DO SET x = r.total; END FOR",
	} {
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectBigQuery)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range []schema.LineageReport{schema.TraceColumnLineage(tree, cat), schema.TraceSelectLineage(tree, cat)} {
			if !r.Complete || describe(r) != "total=orders.total" {
				t.Errorf("%s: %+v", sql, r)
			}
		}
		ast.ReleaseAST(tree)
	}
	tree, err := gosqlx.ParseWithDialect("BEGIN SELECT total FROM orders; SELECT name FROM users; END", keywords.DialectBigQuery)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if schema.TraceColumnLineage(tree, cat).Complete {
		t.Fatal("merged separate query outputs")
	}
}
