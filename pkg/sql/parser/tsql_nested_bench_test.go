// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/scaletest"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func nestedBlocksSQL(n int) string {
	return strings.Repeat("BEGIN ", n) + "SELECT 1; " + strings.Repeat("END; ", n)
}

func nestedTryCatchSQL(n int) string {
	return strings.Repeat("BEGIN TRY ", n) + "SELECT 1; " +
		strings.Repeat("END TRY BEGIN CATCH SELECT 2; END CATCH; ", n)
}

func parseNestedOnce(sql string) error {
	tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err == nil {
		ast.ReleaseAST(tree)
	}
	return err
}

func BenchmarkTSQLNestedBlocks(b *testing.B) {
	for _, n := range []int{100, 250, 500, 2000} {
		sql := nestedBlocksSQL(n)
		b.Run(fmt.Sprintf("begin_%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if err := parseNestedOnce(sql); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	sql := nestedTryCatchSQL(99)
	b.Run("try_99", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := parseNestedOnce(sql); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func nestedAllocs(t *testing.T, sql string) float64 {
	t.Helper()
	return testing.AllocsPerRun(5, func() {
		if err := parseNestedOnce(sql); err != nil {
			t.Fatal(err)
		}
	})
}

// TestTSQLNestedBlocksLinear guards against nested typed blocks rescanning
// and re-rendering their subtree at every level (quadratic in the depth).
func TestTSQLNestedBlocksLinear(t *testing.T) {
	gens := map[string]func(int) string{"begin": nestedBlocksSQL, "try": nestedTryCatchSQL}
	for name, gen := range gens {
		// Stay under the recursion limit so every level is typed.
		small, large := 50, 100
		if name == "begin" {
			small, large = 100, 200
		}
		t.Run(name, func(t *testing.T) {
			a1, a2 := nestedAllocs(t, gen(small)), nestedAllocs(t, gen(large))
			if ratio := a2 / a1; ratio > 2.5 {
				t.Errorf("allocations grew %.2fx for 2x nesting (%v -> %v), want linear", ratio, a1, a2)
			}
			if testing.Short() {
				return
			}
			// Interleave both sizes so runner load affects them equally.
			parse := func(sql string) func() {
				return func() {
					if err := parseNestedOnce(sql); err != nil {
						t.Fatal(err)
					}
				}
			}
			scaletest.AssertLinearGrowth(t, name, 2.5, parse(gen(small)), parse(gen(large)))
		})
	}
}
