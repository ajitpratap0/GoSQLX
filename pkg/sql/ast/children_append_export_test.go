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

package ast

import (
	"reflect"
	"sort"
)

// AppendChildrenForTest exposes appendChildren to the corpus parity tests in
// package ast_test.
func AppendChildrenForTest(dst []Node, n Node) []Node { return appendChildren(dst, n) }

// ChildrenOfForTest exposes childrenOf, the child list the recursive Walk
// used before the shared-buffer traversal, to package ast_test.
func ChildrenOfForTest(n Node) []Node { return childrenOf(n) }

// UncheckedStatementsReference is the UncheckedStatements implementation that
// preceded the pooled visited set and appendChildren, kept verbatim as the
// oracle for the differential test in package ast_test.
func UncheckedStatementsReference(a *AST) []UncheckedStatement {
	if a == nil {
		return nil
	}
	type entry struct {
		node  Node
		index int
		typed bool
	}
	type identity struct {
		typ   reflect.Type
		ptr   uintptr
		typed bool
	}
	seen := make(map[identity]bool)
	reported := make(map[*UtilityStatement]bool)
	var out []UncheckedStatement
	stack := make([]entry, 0, len(a.Statements))
	for i := len(a.Statements) - 1; i >= 0; i-- {
		stack = append(stack, entry{node: a.Statements[i], index: i})
	}
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if tsqlNilNode(current.node) {
			continue
		}
		value := reflect.ValueOf(current.node)
		if value.Kind() == reflect.Pointer {
			key := identity{value.Type(), value.Pointer(), current.typed}
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		if u, ok := current.node.(*UtilityStatement); ok && u.Body == nil {
			topLevel := a.Statements[current.index] == Statement(u)
			procedural := current.typed || (topLevel && uncheckedProceduralKinds[u.Kind]) || isProceduralDo(u)
			if (procedural || u.Unchecked) && !reported[u] {
				reported[u] = true
				kind := u.Kind
				if current.typed {
					kind = stableUncheckedKind(kind)
				}
				out = append(out, UncheckedStatement{Index: current.index, Kind: kind, Pos: u.Pos, Procedural: procedural})
			}
			continue
		}
		switch n := current.node.(type) {
		case *SetStatement:
			if n.Unchecked {
				out = append(out, UncheckedStatement{Index: current.index, Kind: "SET", Pos: n.Pos})
			}
		case *UseStatement:
			if n.Unchecked {
				out = append(out, UncheckedStatement{Index: current.index, Kind: "USE", Pos: n.Pos})
			}
		case *AlterTableOperation:
			if n.Unchecked {
				out = append(out, UncheckedStatement{Index: current.index, Kind: "ALTER TABLE", Pos: n.Pos})
			}
		}
		if w, ok := current.node.(*WithClause); ok && w.Declarations != "" {
			out = append(out, UncheckedStatement{Index: current.index, Kind: withDeclarationsKind(w.Declarations), Pos: w.Pos, Procedural: true})
		}
		switch current.node.(type) {
		case *RoutineBody, *ProcedureStatement, *BlockStatement, *TryCatchStatement, *IfStatement, *WhileStatement,
			*DeclareStatement, *SetVariableStatement, *PrintStatement, *ReturnStatement,
			*ThrowStatement, *RaiserrorStatement, *WaitForStatement, *ExecStatement,
			*CursorOpStatement, *BreakStatement, *ContinueStatement, *GotoStatement,
			*LabelStatement, *CreateRoutineStatement, *CreateTriggerStatement, *CreateTaskStatement:
			current.typed = true
		}
		for _, child := range current.node.Children() {
			stack = append(stack, entry{child, current.index, current.typed})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Index != out[j].Index {
			return out[i].Index < out[j].Index
		}
		if out[i].Pos.Line != out[j].Pos.Line {
			return out[i].Pos.Line < out[j].Pos.Line
		}
		return out[i].Pos.Column < out[j].Pos.Column
	})
	return out
}
