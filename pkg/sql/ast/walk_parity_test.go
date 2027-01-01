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

package ast_test

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"runtime/debug"
	"sync"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// referenceWalk is the recursive Walk that preceded the shared child buffer:
// it allocates childrenOf(node) at every node. It is the oracle for the
// traversal-order tests below.
func referenceWalk(v ast.Visitor, node ast.Node) error {
	if node == nil {
		return nil
	}
	visitor, err := v.Visit(node)
	if err != nil {
		return err
	}
	if visitor == nil {
		return nil
	}
	for _, child := range ast.ChildrenOfForTest(node) {
		if err := referenceWalk(visitor, child); err != nil {
			return err
		}
	}
	_, err = visitor.Visit(nil)
	return err
}

func referenceInspect(node ast.Node, f func(ast.Node) bool) {
	_ = referenceWalk(ast.Inspector(f), node)
}

// visitEvent is one Visit call: the node (nil for the post-order call) and
// the depth of the visitor that received it.
type visitEvent struct {
	node  ast.Node
	depth int
}

// recordingVisitor logs every Visit call. It prunes the children of every
// pruneEvery-th node (0: never) and fails on the failAt-th call (0: never).
// Each child level gets its own visitor value, so the log also shows which
// visitor received the post-order Visit(nil).
type recordingVisitor struct {
	log        *[]visitEvent
	calls      *int
	depth      int
	pruneEvery int
	failAt     int
}

var errStopWalk = errors.New("stop walk")

func (r recordingVisitor) Visit(n ast.Node) (ast.Visitor, error) {
	*r.calls++
	*r.log = append(*r.log, visitEvent{n, r.depth})
	if r.failAt > 0 && *r.calls == r.failAt {
		return nil, errStopWalk
	}
	if n == nil {
		return nil, nil
	}
	if r.pruneEvery > 0 && *r.calls%r.pruneEvery == 0 {
		return nil, nil
	}
	next := r
	next.depth++
	return next, nil
}

func recordWalk(walk func(ast.Visitor, ast.Node) error, node ast.Node, pruneEvery, failAt int) ([]visitEvent, error) {
	var log []visitEvent
	calls := 0
	err := walk(recordingVisitor{log: &log, calls: &calls, pruneEvery: pruneEvery, failAt: failAt}, node)
	return log, err
}

func recordInspect(inspect func(ast.Node, func(ast.Node) bool), node ast.Node, pruneEvery int) []ast.Node {
	var log []ast.Node
	calls := 0
	inspect(node, func(n ast.Node) bool {
		calls++
		log = append(log, n)
		return pruneEvery == 0 || calls%pruneEvery != 0
	})
	return log
}

// sameNode compares nodes by identity: pointer nodes by address, value
// nodes by deep equality.
func sameNode(a, b ast.Node) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	av, bv := reflect.ValueOf(a), reflect.ValueOf(b)
	if av.Type() != bv.Type() {
		return false
	}
	if av.Kind() == reflect.Pointer {
		return av.Pointer() == bv.Pointer()
	}
	return reflect.DeepEqual(a, b)
}

func diffEvents(got, want []visitEvent) string {
	if len(got) != len(want) {
		return fmt.Sprintf("%d Visit calls, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].depth != want[i].depth || !sameNode(got[i].node, want[i].node) {
			return fmt.Sprintf("call %d: got %T at depth %d, want %T at depth %d", i, got[i].node, got[i].depth, want[i].node, want[i].depth)
		}
	}
	return ""
}

func diffNodes(got, want []ast.Node) string {
	if len(got) != len(want) {
		return fmt.Sprintf("%d calls, want %d", len(got), len(want))
	}
	for i := range want {
		if !sameNode(got[i], want[i]) {
			return fmt.Sprintf("call %d: got %T, want %T", i, got[i], want[i])
		}
	}
	return ""
}

// corpusTree is one parsed testdata statement.
type corpusTree struct {
	key  string
	tree *ast.AST
}

// parseWalkCorpus parses every statement of the testdata corpus (all dialects)
// that parses, plus the visit-order corpus of this package.
func parseWalkCorpus(t *testing.T) []corpusTree {
	t.Helper()
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatalf("benchcorpus.Default: %v", err)
	}
	var out []corpusTree
	for _, st := range set.All() {
		tree, err := gosqlx.ParseWithDialect(st.SQL, keywords.SQLDialect(st.Dialect))
		if err != nil || tree == nil {
			continue
		}
		out = append(out, corpusTree{st.Key(), tree})
	}
	for _, c := range visitOrderCorpus {
		tree, err := gosqlx.ParseWithDialect(c.sql, c.dialect)
		if err != nil || tree == nil {
			continue
		}
		out = append(out, corpusTree{"visit_order/" + c.name, tree})
	}
	if len(out) < 1000 {
		t.Fatalf("parsed only %d corpus statements", len(out))
	}
	t.Cleanup(func() {
		for _, c := range out {
			ast.ReleaseAST(c.tree)
		}
	})
	return out
}

// TestAppendChildren_CorpusParity checks appendChildren against childrenOf
// at every node of every parsed corpus statement.
func TestAppendChildren_CorpusParity(t *testing.T) {
	nodes := 0
	for _, c := range parseWalkCorpus(t) {
		referenceInspect(c.tree, func(n ast.Node) bool {
			if n == nil {
				return true
			}
			nodes++
			want := ast.ChildrenOfForTest(n)
			again := ast.ChildrenOfForTest(n)
			got := ast.AppendChildrenForTest(nil, n)
			if len(got) != len(want) {
				t.Fatalf("%s: %T: appendChildren returned %d children, childrenOf %d", c.key, n, len(got), len(want))
			}
			for i := range want {
				if sameNode(got[i], want[i]) {
					continue
				}
				// childrenOf returns a fresh copy for some value-receiver
				// types; the fallback then appends an equal copy.
				if !sameNode(want[i], again[i]) && reflect.DeepEqual(got[i], want[i]) {
					continue
				}
				t.Fatalf("%s: %T child %d: got %T, want %T", c.key, n, i, got[i], want[i])
			}
			return true
		})
	}
	if nodes == 0 {
		t.Fatal("no nodes visited")
	}
}

// TestWalk_CorpusMatchesReference compares Walk and Inspect with the
// recursive reference implementation over the whole corpus: the full
// pre/post-order Visit sequence and which visitor receives each call, with
// pruning, and with an error returned part-way through.
func TestWalk_CorpusMatchesReference(t *testing.T) {
	for _, c := range parseWalkCorpus(t) {
		roots := []ast.Node{c.tree}
		for _, s := range c.tree.Statements {
			roots = append(roots, s)
		}
		for ri, root := range roots {
			full, err := recordWalk(referenceWalk, root, 0, 0)
			if err != nil {
				t.Fatalf("%s: reference walk: %v", c.key, err)
			}
			for _, mode := range []struct {
				name             string
				pruneEvery, fail int
			}{
				{"full", 0, 0},
				{"prune3", 3, 0},
				{"prune7", 7, 0},
				{"fail-first", 0, 1},
				{"fail-middle", 0, len(full)/2 + 1},
				{"fail-last", 0, len(full)},
				{"prune5-fail-middle", 5, len(full)/3 + 1},
			} {
				want, wantErr := recordWalk(referenceWalk, root, mode.pruneEvery, mode.fail)
				got, gotErr := recordWalk(ast.Walk, root, mode.pruneEvery, mode.fail)
				if !errors.Is(gotErr, wantErr) && gotErr != wantErr {
					t.Fatalf("%s root %d %s: Walk error %v, want %v", c.key, ri, mode.name, gotErr, wantErr)
				}
				if d := diffEvents(got, want); d != "" {
					t.Fatalf("%s root %d %s: Walk differs: %s", c.key, ri, mode.name, d)
				}
			}
			for _, prune := range []int{0, 4} {
				want := recordInspect(referenceInspect, root, prune)
				got := recordInspect(ast.Inspect, root, prune)
				if d := diffNodes(got, want); d != "" {
					t.Fatalf("%s root %d prune %d: Inspect differs: %s", c.key, ri, prune, d)
				}
			}
		}
	}
}

// nilSafeNode is a Node whose pointer-receiver Children tolerates a nil
// receiver, so a typed nil of it can sit in a tree without panicking.
type nilSafeNode struct{}

func (*nilSafeNode) TokenLiteral() string { return "" }
func (*nilSafeNode) Children() []ast.Node { return nil }

// growStack makes the goroutine's stack large. Windows delivers the fault of a
// nil dereference on the goroutine's own stack, and its context record can be
// larger than the space Go keeps free there: the process then dies with
// "exception dispatched below goroutine stack bottom" instead of panicking.
//
//go:noinline
func growStack() {
	var frame [64 << 10]byte
	runtime.KeepAlive(&frame)
}

// panics reports whether f panics.
func panics(f func()) (p bool) {
	growStack()
	defer func() { p = recover() != nil }()
	f()
	return false
}

func TestWalk_PruneNilKeyword(t *testing.T) {
	var missing *ast.KeywordArgument
	a, b := &ast.Identifier{Name: "a"}, &ast.Identifier{Name: "b"}
	call := &ast.FunctionCall{Name: "f", Arguments: []ast.Expression{a, missing, b}}
	want := []ast.Node{call, a, nil, missing, b, nil, nil}
	var got []ast.Node
	prune := func(n ast.Node) bool {
		got = append(got, n)
		k, ok := n.(*ast.KeywordArgument)
		return !ok || k != nil
	}

	ast.Inspect(call, prune)
	if d := diffNodes(got, want); d != "" {
		t.Errorf("Inspect: %s", d)
	}
	got = nil
	if err := ast.Walk(ast.Inspector(prune), call); err != nil {
		t.Fatal(err)
	}
	if d := diffNodes(got, want); d != "" {
		t.Errorf("Walk: %s", d)
	}
}

// TestWalk_NilAndTypedNil pins the nil handling Walk and Inspect inherit
// from the recursive implementation: a nil root is not visited, a typed nil
// child is visited like any other node, and a typed nil node whose
// value-receiver Children() cannot run panics in both implementations.
func TestWalk_NilAndTypedNil(t *testing.T) {
	calls := 0
	if err := ast.Walk(ast.Inspector(func(ast.Node) bool { calls++; return true }), nil); err != nil || calls != 0 {
		t.Fatalf("Walk(nil): err %v, %d calls", err, calls)
	}
	ast.Inspect(nil, func(ast.Node) bool { calls++; return true })
	if calls != 0 {
		t.Fatalf("Inspect(nil): %d calls", calls)
	}

	// A typed nil child and a nil child reached through the Node interface:
	// the typed nil is visited (with its post-order call), the nil is not.
	var typedNil *nilSafeNode
	list := &ast.ClusteredBy{Columns: []ast.Node{typedNil, &ast.Identifier{Name: "c"}, nil}}
	want := recordInspect(referenceInspect, list, 0)
	got := recordInspect(ast.Inspect, list, 0)
	if d := diffNodes(got, want); d != "" {
		t.Fatalf("typed nil child: %s", d)
	}
	if len(want) != 6 {
		t.Fatalf("reference visited %d calls, want 6 (list, typed nil, nil, c, nil, nil)", len(want))
	}
	wantEv, _ := recordWalk(referenceWalk, list, 0, 0)
	gotEv, _ := recordWalk(ast.Walk, list, 0, 0)
	if d := diffEvents(gotEv, wantEv); d != "" {
		t.Fatalf("typed nil child (Walk): %s", d)
	}

	for _, leaf := range []ast.Node{(*ast.Identifier)(nil), (*ast.LiteralValue)(nil), (*ast.UtilityStatement)(nil), (*ast.BinaryExpression)(nil), (*ast.SelectStatement)(nil)} {
		parent := &ast.ClusteredBy{Columns: []ast.Node{leaf}}
		ref := panics(func() { referenceInspect(parent, func(ast.Node) bool { return true }) })
		cur := panics(func() { ast.Inspect(parent, func(ast.Node) bool { return true }) })
		if ref != cur {
			t.Errorf("typed nil %T: reference panics=%v, Inspect panics=%v", leaf, ref, cur)
		}
	}
}

// TestWalk_NestedWalkInVisitor runs a Walk from inside a visitor, which
// takes a second buffer from the pool while the outer walk holds the first.
func TestWalk_NestedWalkInVisitor(t *testing.T) {
	tree, err := gosqlx.Parse(inspectSelectJoinWindowSQL)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	defer ast.ReleaseAST(tree)
	count := func(walk func(ast.Node, func(ast.Node) bool), n ast.Node) int {
		c := 0
		walk(n, func(m ast.Node) bool {
			if m != nil {
				c++
			}
			return true
		})
		return c
	}
	nested := func(walk func(ast.Node, func(ast.Node) bool)) []int {
		var sizes []int
		walk(tree, func(n ast.Node) bool {
			if n != nil {
				sizes = append(sizes, count(walk, n))
			}
			return true
		})
		return sizes
	}
	want := nested(referenceInspect)
	got := nested(ast.Inspect)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("nested subtree sizes differ:\n got %v\nwant %v", got, want)
	}
}

// TestWalk_PanicLeavesPoolUsable panics out of a visitor mid-walk and checks
// that later walks are unaffected.
func TestWalk_PanicLeavesPoolUsable(t *testing.T) {
	tree, err := gosqlx.Parse(inspectSelectJoinWindowSQL)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	defer ast.ReleaseAST(tree)
	want := recordInspect(referenceInspect, tree, 0)
	for i := 0; i < 4; i++ {
		func() {
			defer func() { _ = recover() }()
			n := 0
			ast.Inspect(tree, func(ast.Node) bool {
				n++
				if n == len(want)/2 {
					panic("visitor panic")
				}
				return true
			})
		}()
		if d := diffNodes(recordInspect(ast.Inspect, tree, 0), want); d != "" {
			t.Fatalf("after panic %d: %s", i, d)
		}
	}
}

// TestWalk_ConcurrentWalks walks shared trees from many goroutines (run
// with -race): each walk must see the reference sequence.
func TestWalk_ConcurrentWalks(t *testing.T) {
	corpus := parseWalkCorpus(t)
	if len(corpus) > 300 {
		corpus = corpus[:300]
	}
	want := make([][]ast.Node, len(corpus))
	for i, c := range corpus {
		want[i] = recordInspect(referenceInspect, c.tree, 0)
	}
	var wg sync.WaitGroup
	errs := make(chan string, 16)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for round := 0; round < 3; round++ {
				for i := range corpus {
					j := (i + g*37) % len(corpus)
					var got []ast.Node
					if (i+g)%2 == 0 {
						got = recordInspect(ast.Inspect, corpus[j].tree, 0)
					} else {
						ev, _ := recordWalk(ast.Walk, corpus[j].tree, 0, 0)
						for _, e := range ev {
							got = append(got, e.node)
						}
					}
					if d := diffNodes(got, want[j]); d != "" {
						select {
						case errs <- fmt.Sprintf("goroutine %d %s: %s", g, corpus[j].key, d):
						default:
						}
						return
					}
					if u, r := corpus[j].tree.UncheckedStatements(), ast.UncheckedStatementsReference(corpus[j].tree); !reflect.DeepEqual(u, r) {
						select {
						case errs <- fmt.Sprintf("goroutine %d %s: UncheckedStatements differs", g, corpus[j].key):
						default:
						}
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// TestUncheckedStatements_CorpusMatchesReference compares the pooled
// UncheckedStatements with the previous implementation over every corpus
// statement, one tree at a time and as one combined multi-statement tree.
func TestUncheckedStatements_CorpusMatchesReference(t *testing.T) {
	corpus := parseWalkCorpus(t)
	reported := 0
	combined := &ast.AST{}
	for _, c := range corpus {
		got := c.tree.UncheckedStatements()
		want := ast.UncheckedStatementsReference(c.tree)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: UncheckedStatements\n got %+v\nwant %+v", c.key, got, want)
		}
		reported += len(got)
		combined.Statements = append(combined.Statements, c.tree.Statements...)
	}
	if reported == 0 {
		t.Fatal("corpus reported no unchecked statements; the differential test covers nothing")
	}
	// The combined tree grows the pooled scratch past its cap, so it is
	// dropped instead of returned; the following small call must still agree.
	if got, want := combined.UncheckedStatements(), ast.UncheckedStatementsReference(combined); !reflect.DeepEqual(got, want) {
		t.Fatalf("combined tree: %d statements, want %d", len(got), len(want))
	}
	if got, want := corpus[0].tree.UncheckedStatements(), ast.UncheckedStatementsReference(corpus[0].tree); !reflect.DeepEqual(got, want) {
		t.Fatalf("after combined tree: got %+v, want %+v", got, want)
	}
	var nilTree *ast.AST
	if nilTree.UncheckedStatements() != nil {
		t.Fatal("nil AST: want nil")
	}
}

// TestUncheckedStatements_SharedAndCyclicNodes checks hand-built trees that
// share a node between parents and contain a cycle, which the visited set
// exists for.
func TestUncheckedStatements_SharedAndCyclicNodes(t *testing.T) {
	util := &ast.UtilityStatement{Kind: "SET"}
	block := &ast.BlockStatement{Body: []ast.Statement{util, util}}
	cyc := &ast.BlockStatement{}
	cyc.Body = []ast.Statement{cyc, util}
	shared := &ast.WithClause{Declarations: "FUNCTION f RETURN 1"}
	sel1 := &ast.SelectStatement{With: shared}
	sel2 := &ast.SelectStatement{With: shared}
	tree := &ast.AST{Statements: []ast.Statement{block, cyc, sel1, sel2, block}}
	got := tree.UncheckedStatements()
	want := ast.UncheckedStatementsReference(tree)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if len(want) == 0 {
		t.Fatal("fixture reports nothing")
	}
}

// transientStmt is a statement whose Children allocate fresh child nodes on
// every call, so those children are reachable only through the traversal.
type transientStmt struct {
	ast.UtilityStatement
	n int
}

func (s *transientStmt) Children() []ast.Node {
	kids := make([]ast.Node, 0, s.n)
	for i := 0; i < s.n; i++ {
		kids = append(kids, &ast.UtilityStatement{Kind: "SET", Pos: models.Location{Line: i + 1, Column: 1}})
	}
	return kids
}

// TestUncheckedStatements_TransientChildrenSurviveGC checks that a child freed
// while the traversal runs cannot have its address reused by a later node and
// be mistaken for an already-visited one.
func TestUncheckedStatements_TransientChildrenSurviveGC(t *testing.T) {
	const kids = 4000
	defer debug.SetGCPercent(debug.SetGCPercent(1))
	for round := 0; round < 5; round++ {
		block := &ast.BlockStatement{Body: []ast.Statement{&transientStmt{n: kids}}}
		tree := &ast.AST{Statements: []ast.Statement{block}}
		runtime.GC()
		if got := tree.UncheckedStatements(); len(got) != kids {
			t.Fatalf("round %d: reported %d unchecked statements, want %d", round, len(got), kids)
		}
	}
}
