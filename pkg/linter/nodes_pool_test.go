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

package linter_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// nodesProbe returns a rule whose Check reads Context.Nodes() from several
// goroutines at once and compares every result with a fresh ast.Inspect of
// the same tree: the pooled node list must hold exactly this statement's nodes
// in preorder, whatever an earlier LintString left in a recycled buffer.
func nodesProbe(t *testing.T, readers int) linter.Rule {
	return lifetimeRule("NODES", func(ctx *linter.Context) ([]linter.Violation, error) {
		var want []ast.Node
		if ctx.AST != nil {
			for _, stmt := range ctx.AST.Statements {
				ast.Inspect(stmt, func(n ast.Node) bool {
					if n != nil {
						want = append(want, n)
					}
					return true
				})
			}
		}
		var wg sync.WaitGroup
		for range readers {
			wg.Go(func() {
				got := ctx.Nodes()
				if len(got) != len(want) {
					t.Errorf("Nodes() len = %d, want %d", len(got), len(want))
					return
				}
				for i := range got {
					if got[i] != want[i] {
						t.Errorf("Nodes()[%d] = %T %p, want %T %p", i, got[i], got[i], want[i], want[i])
						return
					}
				}
			})
		}
		wg.Wait() // Join before Check returns: the list is borrowed until then.
		return []linter.Violation{{Rule: "NODES", Message: fmt.Sprint(len(want))}}, nil
	})
}

// nodesPoolInputs alternate small, large and node-free inputs, so a recycled
// buffer is reused for a statement of a different size.
func nodesPoolInputs() []string {
	cols := make([]string, 300)
	for i := range cols {
		cols[i] = fmt.Sprintf("c%d + %d", i, i)
	}
	return []string{
		"SELECT id FROM users WHERE id = 1",
		"SELECT " + strings.Join(cols, ", ") + " FROM wide",
		"SELECT 1; SELECT a FROM t WHERE a IN (SELECT b FROM u)",
		"",
		"SELECT FROM",
		"-- only a comment",
		"WITH c AS (SELECT * FROM a) SELECT * FROM c JOIN d ON c.id = d.id",
	}
}

// TestNodesPoolReuseAcrossLintString calls Nodes() from several goroutines
// inside one Check, then lets the next LintString calls reuse the recycled
// buffer, sequentially and from concurrent linters. Run under -race.
func TestNodesPoolReuseAcrossLintString(t *testing.T) {
	inputs := nodesPoolInputs()
	l := linter.New(append(benchRules(), nodesProbe(t, 4))...)
	want := make([]linter.FileResult, len(inputs))
	for i, sql := range inputs {
		want[i] = l.LintString(sql, "nodes.sql")
	}
	for round := range 20 {
		for i, sql := range inputs {
			if !equalPoolResult(t, l.LintString(sql, "nodes.sql"), want[i]) {
				t.Fatalf("round %d input %d differs", round, i)
			}
		}
	}
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for round := range 10 {
				i := (worker + round) % len(inputs)
				if !equalPoolResult(t, l.LintString(inputs[i], "nodes.sql"), want[i]) {
					return
				}
			}
		})
	}
	wg.Wait()
}

// TestNodesPoolClearsReleasedBuffer checks that LintString clears the node
// list before recycling it, so the pool does not keep a released AST
// reachable. The rule keeps an alias past Check, which real rules must not
// do, only to observe the buffer afterwards.
func TestNodesPoolClearsReleasedBuffer(t *testing.T) {
	var kept []ast.Node
	keep := lifetimeRule("KEEP", func(ctx *linter.Context) ([]linter.Violation, error) {
		nodes := ctx.Nodes()
		kept = nodes[:len(nodes):len(nodes)]
		return nil, nil
	})
	res := linter.New(keep).LintString("SELECT a, b FROM t WHERE a = 1", "keep.sql")
	if res.Error != nil || res.SyntaxError() != nil {
		t.Fatalf("unexpected error: %#v", res)
	}
	if len(kept) == 0 {
		t.Fatal("Nodes() was empty")
	}
	for i, n := range kept {
		if n != nil {
			t.Fatalf("released node list entry %d = %T, want nil", i, n)
		}
	}
}

// TestNodesUnreleasedContextKeepsList checks that a Context built by the
// caller, which LintString never releases, keeps its cached list intact while
// other LintString calls recycle their own buffers.
func TestNodesUnreleasedContextKeepsList(t *testing.T) {
	tree, err := gosqlx.Parse("SELECT id, name FROM users WHERE id IN (SELECT id FROM admins)")
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	ctx := linter.NewContext("", "own.sql").WithAST(tree, nil)
	first := ctx.Nodes()
	snapshot := append([]ast.Node(nil), first...)
	if len(snapshot) == 0 {
		t.Fatal("Nodes() was empty")
	}
	l := linter.New(benchRules()...)
	for _, sql := range nodesPoolInputs() {
		_ = l.LintString(sql, "other.sql")
	}
	again := ctx.Nodes()
	if &again[0] != &first[0] || len(again) != len(snapshot) {
		t.Fatal("cached list was replaced")
	}
	for i := range snapshot {
		if again[i] != snapshot[i] {
			t.Fatalf("cached entry %d changed", i)
		}
	}
}
