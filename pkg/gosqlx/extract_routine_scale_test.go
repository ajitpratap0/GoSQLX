// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestRoutineBindingIndex(t *testing.T) {
	t.Run("scope restoration", func(t *testing.T) {
		scope := routineScope{postgres: true}
		scope.bindings = scope.inline[:0]
		record := routineName{name: "r"}
		scope.bind([]string{"r"}, ast.RoutineNameFlags{ast.RoutineNameRecord}, "outer")
		if scope.index != nil {
			t.Fatal("small scope built an index")
		}
		mark := len(scope.bindings)
		for i := range len(scope.inline) {
			scope.bind([]string{fmt.Sprintf("v%d", i)}, nil, "")
		}
		if scope.index == nil || scope.lookup(routineName{name: "v0"}) < 0 {
			t.Fatal("large scope did not index its declarations")
		}
		scope.bind([]string{"r"}, nil, "inner")
		if scope.isRecord(record) {
			t.Fatal("inner scalar should shadow the outer record")
		}
		if !scope.isRecord(routineName{qualifier: "outer", name: "r"}) {
			t.Fatal("outer record should remain visible through its qualifier")
		}
		scope.restore(mark)
		if !scope.isRecord(record) || scope.lookup(routineName{name: "v0"}) >= 0 ||
			scope.lookup(routineName{qualifier: "inner", name: "r"}) >= 0 {
			t.Fatal("restoring the scope did not restore the outer bindings")
		}
	})

	t.Run("case folding", func(t *testing.T) {
		scope := routineScope{}
		scope.bindings = scope.inline[:0]
		scope.bind([]string{"Key", "Straße"}, nil, "")
		for i := range len(scope.inline) {
			scope.bind([]string{fmt.Sprintf("v%d", i)}, nil, "")
		}
		if scope.lookup(routineName{name: "KEY"}) < 0 || scope.lookup(routineName{name: "STRAẞE"}) < 0 ||
			scope.lookup(routineName{name: "STRASSE"}) >= 0 {
			t.Fatal("indexed names should match the same identifiers as strings.EqualFold")
		}
	})
}

func BenchmarkExtractRoutineColumns(b *testing.B) {
	for _, size := range []int{8, 128, 512, 2048} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			var sql strings.Builder
			sql.WriteString("CREATE PROCEDURE p() BEGIN ")
			for i := range size {
				fmt.Fprintf(&sql, "DECLARE v%d INT; ", i)
			}
			for i := range size {
				fmt.Fprintf(&sql, "SELECT v%d, id FROM orders; ", i)
			}
			sql.WriteString("END;")
			tree, err := ParseWithDialect(sql.String(), keywords.DialectMySQL)
			if err != nil {
				b.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if got := ExtractColumns(tree); !slices.Equal(got, []string{"id"}) {
				b.Fatalf("columns = %q, want [id]", got)
			}
			b.ReportAllocs()
			for b.Loop() {
				_ = ExtractColumns(tree)
			}
		})
	}
}
