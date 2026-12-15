// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"strings"
	"testing"
	"time"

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

func nestedTime(t *testing.T, sql string) time.Duration {
	t.Helper()
	best := time.Duration(1<<63 - 1)
	for i := 0; i < 7; i++ {
		start := time.Now()
		if err := parseNestedOnce(sql); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < best {
			best = d
		}
	}
	return best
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
			// Scheduling noise on shared CI runners only ever adds time, so the
			// best observed time is the estimate closest to the real cost.
			// Interleave the two sizes over several rounds so a busy period
			// slows both, and compare the best time of each: a quadratic
			// regression is still about 4x, while noise can no longer push a
			// linear parse past the bound (a Windows runner reported 2.7x).
			sqlSmall, sqlLarge := gen(small), gen(large)
			t1, t2 := nestedTime(t, sqlSmall), nestedTime(t, sqlLarge)
			for round := 1; round < 3; round++ {
				t1 = min(t1, nestedTime(t, sqlSmall))
				t2 = min(t2, nestedTime(t, sqlLarge))
			}
			if ratio := float64(t2) / float64(t1); ratio > 2.5 {
				t.Errorf("time grew %.2fx for 2x nesting (%v -> %v), want linear", ratio, t1, t2)
			}
		})
	}
}
