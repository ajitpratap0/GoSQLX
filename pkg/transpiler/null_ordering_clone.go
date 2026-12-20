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
	"reflect"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// cloneExpr returns an independent deep copy of e. The copy shares no node
// with e, so rewrite rules and pool release treat the two separately.
func cloneExpr(e ast.Expression) ast.Expression {
	if e == nil {
		return nil
	}
	c, _ := cloneValue(reflect.ValueOf(e), map[uintptr]reflect.Value{})
	out, _ := c.Interface().(ast.Expression)
	return out
}

// cloneExpression returns a deep copy of e that shares no node with it, so
// both can be released to the pools. It reports false, and the caller keeps
// the original form, when e holds a value it cannot copy safely (a channel, a
// function or an unexported reference).
func cloneExpression(e ast.Expression) (ast.Expression, bool) {
	if e == nil {
		return nil, false
	}
	v, ok := cloneValue(reflect.ValueOf(e), map[uintptr]reflect.Value{})
	if !ok {
		return nil, false
	}
	c, ok := v.Interface().(ast.Expression)
	return c, ok
}

var literalPtrType = reflect.TypeFor[*ast.LiteralValue]()

// cloneValue copies v deeply. A node reached twice in v is copied once
// (memo), so the copy keeps v's shape. It reports false when the copy still
// shares a reference with v: a channel, function or unsafe pointer, or an
// unexported field that holds a reference (cloneLiteral copies the one the
// AST has).
func cloneValue(v reflect.Value, memo map[uintptr]reflect.Value) (reflect.Value, bool) {
	switch v.Kind() {
	case reflect.Pointer:
		return clonePointer(v, memo)
	case reflect.Interface:
		if v.IsNil() {
			return v, true
		}
		c, ok := cloneValue(v.Elem(), memo)
		out := reflect.New(v.Type()).Elem()
		out.Set(c)
		return out, ok
	case reflect.Struct:
		return cloneStruct(v, memo)
	case reflect.Slice:
		if v.IsNil() {
			return v, true
		}
		return cloneElems(reflect.MakeSlice(v.Type(), v.Len(), v.Len()), v, memo)
	case reflect.Array:
		return cloneElems(reflect.New(v.Type()).Elem(), v, memo)
	case reflect.Map:
		return cloneMap(v, memo)
	case reflect.Chan, reflect.Func, reflect.UnsafePointer:
		return v, v.IsNil()
	}
	return v, true
}

func clonePointer(v reflect.Value, memo map[uintptr]reflect.Value) (reflect.Value, bool) {
	if v.IsNil() {
		return v, true
	}
	if c, ok := memo[v.Pointer()]; ok {
		return c, true
	}
	if v.Type() == literalPtrType {
		c := reflect.ValueOf(cloneLiteral(v.Interface().(*ast.LiteralValue)))
		memo[v.Pointer()] = c
		return c, true
	}
	c := reflect.New(v.Type().Elem())
	memo[v.Pointer()] = c
	e, ok := cloneValue(v.Elem(), memo)
	c.Elem().Set(e)
	return c, ok
}

func cloneStruct(v reflect.Value, memo map[uintptr]reflect.Value) (reflect.Value, bool) {
	out := reflect.New(v.Type()).Elem()
	out.Set(v)
	ok := true
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		f := out.Field(i)
		if !t.Field(i).IsExported() {
			ok = ok && shallowSafe(f)
			continue
		}
		c, fok := cloneValue(v.Field(i), memo)
		f.Set(c)
		ok = ok && fok
	}
	return out, ok
}

// cloneElems copies the elements of the slice or array v into out.
func cloneElems(out, v reflect.Value, memo map[uintptr]reflect.Value) (reflect.Value, bool) {
	ok := true
	for i := 0; i < v.Len(); i++ {
		c, eok := cloneValue(v.Index(i), memo)
		out.Index(i).Set(c)
		ok = ok && eok
	}
	return out, ok
}

func cloneMap(v reflect.Value, memo map[uintptr]reflect.Value) (reflect.Value, bool) {
	if v.IsNil() {
		return v, true
	}
	out := reflect.MakeMapWithSize(v.Type(), v.Len())
	ok := true
	it := v.MapRange()
	for it.Next() {
		c, eok := cloneValue(it.Value(), memo)
		out.SetMapIndex(it.Key(), c)
		ok = ok && eok
	}
	return out, ok
}

// shallowSafe reports whether an unexported field may be shared by a copy:
// it holds no reference.
func shallowSafe(f reflect.Value) bool {
	switch f.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Map, reflect.Chan, reflect.Func, reflect.UnsafePointer:
		return f.IsNil()
	case reflect.Struct, reflect.Array:
		return false
	}
	return true
}

// cloneLiteral copies a literal with its own string metadata, which the
// string retargeting may change in place.
func cloneLiteral(l *ast.LiteralValue) *ast.LiteralValue {
	c := &ast.LiteralValue{Value: l.Value, Type: l.Type}
	if x := l.DialectExtras(); x != (ast.LiteralExtras{}) {
		*c.EnsureExtras() = x
	}
	return c
}
