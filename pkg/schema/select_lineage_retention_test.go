// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"runtime"
	"testing"
	"weak"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func TestTraceSelectLineageDoesNotRetainInput(t *testing.T) {
	cat := NewCatalog()
	s := NewSchema("public")
	users := NewTable("users")
	users.AddColumn(&Column{Name: "id"})
	s.AddTable(users)
	cat.AddSchema(s)

	var kept LineageReport
	wp := func() weak.Pointer[byte] {
		// Share the loader's one MiB retention fixture and collection check.
		sql, wp := largeDDL("SELECT id, id AS renamed FROM users")
		tree, err := gosqlx.Parse(sql)
		if err != nil {
			t.Fatal(err)
		}
		defer ast.ReleaseAST(tree)
		kept = TraceSelectLineage(tree, cat)
		return wp
	}()
	if !ddlCollected(wp) {
		t.Error("lineage report keeps the entire SQL input alive")
	}
	if !kept.Complete || len(kept.Outputs) != 2 || kept.Outputs[0].Name != "id" || kept.Outputs[1].Name != "renamed" {
		t.Fatalf("expected the direct and aliased labels: %+v", kept)
	}
	runtime.KeepAlive(kept)
}

func TestTraceNestedSelectDependenciesDoesNotRetainInput(t *testing.T) {
	cat := NewCatalog()
	s := NewSchema("public")
	users := NewTable("users")
	users.AddColumn(&Column{Name: "id"})
	s.AddTable(users)
	cat.AddSchema(s)

	var kept NestedSelectDependencies
	wp := func() weak.Pointer[byte] {
		sql, wp := largeDDL(`SELECT outer_d.k AS result_id
            FROM (SELECT inner_d.id AS k FROM (SELECT id FROM users) inner_d) outer_d`)
		tree, err := gosqlx.Parse(sql)
		if err != nil {
			t.Fatal(err)
		}
		defer ast.ReleaseAST(tree)
		kept = TraceNestedSelectDependencies(tree, cat)
		return wp
	}()
	if !ddlCollected(wp) {
		t.Error("nested report keeps the entire SQL input alive")
	}
	if !kept.Complete || len(kept.Outputs) != 1 || kept.Outputs[0].Name != "result_id" ||
		len(kept.Derived) != 1 || kept.Derived[0].Alias != "outer_d" ||
		len(kept.Derived[0].Derived) != 1 || kept.Derived[0].Derived[0].Alias != "inner_d" {
		t.Fatalf("unexpected labels after release: %+v", kept)
	}
	runtime.KeepAlive(kept)
}

func TestTraceColumnLineageDoesNotRetainInput(t *testing.T) {
	cat := NewCatalog()
	s := NewSchema("public")
	users := NewTable("users")
	users.AddColumn(&Column{Name: "id"})
	s.AddTable(users)
	cat.AddSchema(s)

	var kept LineageReport
	wp := func() weak.Pointer[byte] {
		sql, wp := largeDDL(`WITH c(renamed) AS (SELECT id FROM users)
			SELECT c.*, upper(renamed) AS loud, missing FROM c`)
		tree, err := gosqlx.Parse(sql)
		if err != nil {
			t.Fatal(err)
		}
		defer ast.ReleaseAST(tree)
		kept = TraceColumnLineage(tree, cat)
		return wp
	}()
	if !ddlCollected(wp) {
		t.Error("lineage report keeps the entire SQL input alive")
	}
	if len(kept.Outputs) != 3 || kept.Outputs[0].Name != "renamed" || kept.Outputs[1].Name != "loud" || kept.Outputs[2].Resolved {
		t.Fatalf("unexpected outputs after release: %+v", kept)
	}
	runtime.KeepAlive(kept)
}
