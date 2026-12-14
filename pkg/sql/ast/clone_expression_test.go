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
	"testing"
)

// pointersIn collects the addresses of every pointer, slice backing array and
// map reachable from v through exported fields.
func pointersIn(v reflect.Value, out map[uintptr]struct{}) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		if _, ok := out[v.Pointer()]; ok {
			return
		}
		out[v.Pointer()] = struct{}{}
		pointersIn(v.Elem(), out)
	case reflect.Interface:
		if !v.IsNil() {
			pointersIn(v.Elem(), out)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				pointersIn(v.Field(i), out)
			}
		}
	case reflect.Slice:
		if v.IsNil() {
			return
		}
		if v.Len() > 0 {
			out[v.Pointer()] = struct{}{}
		}
		for i := 0; i < v.Len(); i++ {
			pointersIn(v.Index(i), out)
		}
	case reflect.Map:
		if !v.IsNil() {
			out[v.Pointer()] = struct{}{}
		}
	}
}

func TestCloneExpressionSharesNothing(t *testing.T) {
	shared := &Identifier{Name: "s"}
	lit := &LiteralValue{Value: "x", Type: "string"}
	lit.EnsureExtras().Prefix = "N"
	orig := &BinaryExpression{
		Left:     &UnaryExpression{Operator: Minus, Expr: &LiteralValue{Value: "7", Type: "int"}},
		Operator: "%",
		Right: &FunctionCall{Name: "f", Arguments: []Expression{
			&TupleExpression{Expressions: []Expression{shared, lit}},
			&CaseExpression{WhenClauses: []WhenClause{{Condition: shared, Result: &Identifier{Name: "r"}}}},
			nil,
		}},
	}
	got, ok := cloneExpression(orig).(*BinaryExpression)
	if !ok {
		t.Fatalf("clone type %T", got)
	}
	if !reflect.DeepEqual(orig, got) {
		t.Fatalf("clone differs:\n%#v\n%#v", orig, got)
	}
	a, b := map[uintptr]struct{}{}, map[uintptr]struct{}{}
	pointersIn(reflect.ValueOf(orig), a)
	pointersIn(reflect.ValueOf(got), b)
	for p := range b {
		if _, ok := a[p]; ok {
			t.Fatalf("clone shares %#x with the original", p)
		}
	}
	call, ok := got.Right.(*FunctionCall)
	if !ok {
		t.Fatalf("right %T", got.Right)
	}
	tuple, ok1 := call.Arguments[0].(*TupleExpression)
	cs, ok2 := call.Arguments[1].(*CaseExpression)
	if !ok1 || !ok2 || tuple.Expressions[0] != cs.WhenClauses[0].Condition {
		t.Fatal("a pointer shared inside the original is not shared inside the clone")
	}
	litCopy, ok := tuple.Expressions[1].(*LiteralValue)
	if !ok || litCopy.extras == lit.extras || litCopy.DialectExtras() != lit.DialectExtras() {
		t.Fatal("a literal's mutable metadata is shared or lost")
	}
	if cloneExpression(nil) != nil {
		t.Fatal("clone of nil is not nil")
	}
}

// A map of expressions (TimeTravelClause.Named) is copied with cloned
// values; arrays of nodes are copied element by element.
func TestCloneExpressionMapsAndArrays(t *testing.T) {
	ts := &LiteralValue{Value: "2024-01-01", Type: "string"}
	orig := &TimeTravelClause{Kind: "AT", Named: map[string]Expression{"TIMESTAMP": ts, "NONE": nil}}
	got, ok := cloneExpression(orig).(*TimeTravelClause)
	if !ok {
		t.Fatalf("clone type %T", got)
	}
	if !reflect.DeepEqual(orig, got) {
		t.Fatalf("clone differs:\n%#v\n%#v", orig, got)
	}
	if reflect.ValueOf(got.Named).Pointer() == reflect.ValueOf(orig.Named).Pointer() || got.Named["TIMESTAMP"] == Expression(ts) {
		t.Fatal("clone shares the map or its values with the original")
	}
	if c, ok := cloneExpression(&TimeTravelClause{Kind: "AT"}).(*TimeTravelClause); !ok || c.Named != nil {
		t.Fatalf("nil map not kept nil: %#v", c)
	}

	id := &Identifier{Name: "a"}
	arr := [2]Expression{id, id}
	c := expressionCloner{memo: map[clonedPointer]reflect.Value{}}
	out, ok := c.clone(reflect.ValueOf(arr)).Interface().([2]Expression)
	if !ok || !reflect.DeepEqual(arr, out) {
		t.Fatalf("array clone = %#v", out)
	}
	if out[0] == Expression(id) || out[0] != out[1] {
		t.Fatal("array clone shares nodes with the original or splits a shared pointer")
	}
}
