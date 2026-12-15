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

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// TestCloneExprIsIndependent checks that a sort key built from a select-list
// expression shares no node with it: the AST pools release every node once,
// so a shared node would be returned to its pool twice.
func TestCloneExprIsIndependent(t *testing.T) {
	col := &ast.Identifier{Name: "a"}
	orig := &ast.BinaryExpression{
		Left:     col,
		Operator: "+",
		Right:    &ast.FunctionCall{Name: "COALESCE", Arguments: []ast.Expression{col, &ast.LiteralValue{Value: "0", Type: "int"}}},
	}
	got, ok := cloneExpr(orig).(*ast.BinaryExpression)
	if !ok {
		t.Fatalf("clone has type %T", got)
	}
	if got == orig || got.Left == orig.Left || got.Right == orig.Right {
		t.Fatal("clone shares a node with the original")
	}
	fn, ok := got.Right.(*ast.FunctionCall)
	if !ok {
		t.Fatalf("cloned right operand has type %T", got.Right)
	}
	if fn.Arguments[0] == ast.Expression(col) {
		t.Fatal("clone shares an argument with the original")
	}
	// A node reached twice in the original is copied once, so the copy keeps
	// the original's shape.
	if fn.Arguments[0] != got.Left {
		t.Fatal("clone did not preserve a node shared within the original")
	}
	if got.SQL() != orig.SQL() {
		t.Fatalf("clone renders %q, original %q", got.SQL(), orig.SQL())
	}
	left, ok := got.Left.(*ast.Identifier)
	if !ok {
		t.Fatalf("cloned left operand has type %T", got.Left)
	}
	left.Name = "b"
	if col.Name != "a" {
		t.Fatal("changing the clone changed the original")
	}
}
