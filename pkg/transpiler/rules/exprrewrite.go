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

package rules

import (
	"reflect"

	"github.com/ajitpratap0/GoSQLX/pkg/internal/reflplan"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// exprRewriter replaces one expression with another. It returns e itself (or
// nil) to leave the slot alone, or a replacement expression. An error stops
// the walk and is reported by rewriteExprs.
type exprRewriter func(e ast.Expression) (ast.Expression, error)

// RewriteExpressions is rewriteExprs for the transpiler's own rewrites.
func RewriteExpressions(stmt ast.Statement, fn func(ast.Expression) (ast.Expression, error)) error {
	return rewriteExprs(stmt, fn)
}

// rewriteExprs walks every settable expression slot reachable from stmt,
// children before parents, and lets fn replace the expression held in each
// slot. Expressions live in interface-typed fields, slices and value structs
// (JoinClause, WhenClause, ...) that ast.Walk cannot replace in place, hence
// reflection. A replacement is only stored when its type is assignable to the
// slot, so a slot typed as a narrower interface is never corrupted. The seen
// set keeps shared pointers from being visited twice.
func rewriteExprs(stmt ast.Statement, fn exprRewriter) error {
	if stmt == nil {
		return nil
	}
	v := reflect.ValueOf(stmt)
	w := &exprWalker{fn: fn, seen: make(map[uintptr]struct{})}
	w.walk(v, reflplan.Of(v.Type()))
	return w.err
}

type exprWalker struct {
	fn   exprRewriter
	seen map[uintptr]struct{}
	err  error
}

func (w *exprWalker) walk(v reflect.Value, p *reflplan.Plan) {
	if w.err != nil {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		ptr := v.Pointer()
		if _, ok := w.seen[ptr]; ok {
			return
		}
		w.seen[ptr] = struct{}{}
		w.walk(v.Elem(), p.Elem)
	case reflect.Interface:
		if !v.IsNil() {
			e := v.Elem()
			w.walk(e, reflplan.Of(e.Type()))
		}
	case reflect.Struct:
		for _, f := range p.Fields {
			w.slot(v.Field(f.Index), f.Plan)
		}
	case reflect.Slice, reflect.Array:
		if !p.Elem.Reach {
			return
		}
		for i := 0; i < v.Len(); i++ {
			w.slot(v.Index(i), p.Elem)
		}
	}
}

// slot rewrites the children of the value in a slot first, then offers the
// slot's own expression to fn.
func (w *exprWalker) slot(slot reflect.Value, p *reflplan.Plan) {
	w.walk(slot, p)
	if w.err != nil || slot.Kind() != reflect.Interface || slot.IsNil() || !slot.CanSet() {
		return
	}
	e, ok := slot.Interface().(ast.Expression)
	if !ok {
		return
	}
	repl, err := w.fn(e)
	if err != nil {
		w.err = err
		return
	}
	if repl == nil || repl == e {
		return
	}
	rv := reflect.ValueOf(repl)
	if rv.Type().AssignableTo(slot.Type()) {
		slot.Set(rv)
	}
}

// anyExpr reports whether pred holds for any expression node in stmt. It is a
// cheap pre-check so statements without the construct skip the reflective walk.
func anyExpr(stmt ast.Statement, pred func(ast.Node) bool) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		if found {
			return false
		}
		if n != nil && pred(n) {
			found = true
			return false
		}
		return true
	})
	return found
}

// step is a rewrite with a cheap node test: pred reports whether a node is
// one the rewrite acts on, apply performs the rewrite. The exported rules run a
// step on its own (rule); the transpiler plan scans a statement once for every
// step's node test and applies only the steps that matched (see plan.go), so a
// statement without these constructs costs one traversal rather than one per
// step.
type step struct {
	pred  func(ast.Node) bool
	apply func(ast.Statement) error
}

// rule runs apply when the statement holds a node pred accepts.
func (s step) rule(stmt ast.Statement) error {
	if stmt == nil || !anyExpr(stmt, s.pred) {
		return nil
	}
	return s.apply(stmt)
}

// exprStep builds a step that replaces expressions with fn.
func exprStep(pred func(ast.Node) bool, fn exprRewriter) step {
	return step{pred: pred, apply: func(stmt ast.Statement) error { return rewriteExprs(stmt, fn) }}
}
