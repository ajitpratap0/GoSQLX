// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestClickHouseWildcardLineage(t *testing.T) {
	cat := columnLineageCatalog(t)
	table := schema.NewTable("t3")
	for _, col := range []string{"a", "b", "c"} {
		table.AddColumn(&schema.Column{Name: col})
	}
	cat.Schemas["app"].AddTable(table)
	r := traceColumns(t, cat, keywords.DialectClickHouse, "SELECT * REPLACE (b AS a) EXCEPT (c) FROM t3")
	if !r.Complete || describe(r) != "a=t3.b, b=t3.b" {
		t.Errorf("disjoint: %+v", r)
	}
	r = traceColumns(t, cat, keywords.DialectClickHouse, "SELECT * REPLACE (b AS a) REPLACE (a AS a) FROM t3")
	if r.Complete || len(r.Outputs) != 0 {
		t.Errorf("reported lineage through nested wildcard: %+v", r)
	}
}

func TestScopedCatalogEmptyCall(t *testing.T) {
	cat := scopeCatalog()
	cat.Schemas["public"].AddTable(schema.NewTable("t"))
	tree, err := parser.ParseWithDialect("SELECT count() FROM t AS sample", keywords.DialectClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if got := schema.NewScopedCatalogValidator(cat).ValidateAST(tree); len(got) != 0 {
		t.Errorf("count(): %v", got)
	}
}
