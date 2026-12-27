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
