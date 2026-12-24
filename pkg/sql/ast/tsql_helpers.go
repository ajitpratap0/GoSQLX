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
	"strings"
)

// appendTSQLChild excludes both nil interfaces and typed nil child pointers.
func appendTSQLChild(nodes []Node, child Node) []Node {
	if tsqlNilNode(child) {
		return nodes
	}
	return append(nodes, child)
}

func tsqlNilNode(node Node) bool {
	if node == nil {
		return true
	}
	v := reflect.ValueOf(node)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

func tsqlKeyword(keyword, fallback string) string {
	if keyword != "" {
		return strings.ToUpper(keyword)
	}
	return fallback
}

func tsqlRoutineKind(n CreateRoutineStatement) string {
	prefix := "CREATE "
	if n.Alter {
		prefix = "ALTER "
	}
	return prefix + tsqlKeyword(n.Keyword, strings.ToUpper(n.Kind))
}

// StatementKind returns a statement's leading kind for both legacy and typed
// nodes. Routine kinds preserve PROC versus PROCEDURE as the legacy parser does.
// CREATE OR ALTER routines have the legacy CREATE kind.
// Parsed EXECUTE keeps its kind. Embedded and hand-built executions without
// source text normalize to EXEC. Labels return LABEL, and other statements use
// their upper-cased TokenLiteral. A nil statement returns an empty string.
func StatementKind(s Statement) string {
	if tsqlNilNode(s) {
		return ""
	}
	switch node := s.(type) {
	case *UtilityStatement:
		return node.Kind
	case *ExecStatement:
		if node.Text != "" {
			return node.TokenLiteral()
		}
		return "EXEC"
	case *LabelStatement:
		return "LABEL"
	default:
		return strings.ToUpper(s.TokenLiteral())
	}
}

// HasOpaqueTSQL reports whether a UtilityStatement occurs below a typed T-SQL
// statement. Top-level legacy utility statements alone do not count. Traversal
// is iterative, and shared or cyclic pointer nodes are visited once per context.
func (a *AST) HasOpaqueTSQL() bool {
	if a == nil {
		return false
	}
	type entry struct {
		node  Node
		typed bool
	}
	type identity struct {
		typ   reflect.Type
		ptr   uintptr
		typed bool
	}
	seen := make(map[identity]bool)
	stack := make([]entry, 0, len(a.Statements))
	for _, s := range a.Statements {
		stack = append(stack, entry{node: s})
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
		if _, ok := current.node.(*UtilityStatement); ok && current.typed {
			return true
		}
		switch current.node.(type) {
		case *BlockStatement, *TryCatchStatement, *IfStatement, *WhileStatement,
			*DeclareStatement, *SetVariableStatement, *PrintStatement, *ReturnStatement,
			*ThrowStatement, *RaiserrorStatement, *WaitForStatement, *ExecStatement,
			*CursorOpStatement, *BreakStatement, *ContinueStatement, *GotoStatement,
			*LabelStatement, *CreateRoutineStatement:
			current.typed = true
		}
		for _, child := range current.node.Children() {
			stack = append(stack, entry{child, current.typed})
		}
	}
	return false
}
