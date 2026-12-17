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

import "reflect"

// cloneExpression returns a deep copy of e for a rewrite that needs the same
// expression twice. Release walks put every pooled node they reach, so one
// node reachable from two places would be put twice; the copy shares no
// pointer, slice or map with e. Pointers shared inside e stay shared inside
// the copy. Unexported fields hold no child nodes and are copied as they
// are, except a literal's mutable string metadata, which gets its own copy.
func cloneExpression(e Expression) Expression {
	if e == nil {
		return nil
	}
	c := expressionCloner{memo: map[clonedPointer]reflect.Value{}}
	out, _ := c.clone(reflect.ValueOf(&e).Elem()).Interface().(Expression)
	return out
}

type clonedPointer struct {
	typ  reflect.Type
	addr uintptr
}

type expressionCloner struct {
	memo map[clonedPointer]reflect.Value
}

func (c *expressionCloner) clone(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		key := clonedPointer{v.Type(), v.Pointer()}
		if out, ok := c.memo[key]; ok {
			return out
		}
		out := reflect.New(v.Type().Elem())
		c.memo[key] = out
		out.Elem().Set(c.clone(v.Elem()))
		if lit, ok := out.Interface().(*LiteralValue); ok && lit.extras != nil && !isSharedLiteralExtras(lit.extras) {
			x := *lit.extras // EnsureExtras mutates it in place
			lit.extras = &x
		}
		return out
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(c.clone(v.Elem()))
		return out
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				out.Field(i).Set(c.clone(v.Field(i)))
			}
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(c.clone(v.Index(i)))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(c.clone(v.Index(i)))
		}
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		iter := v.MapRange()
		for iter.Next() {
			out.SetMapIndex(iter.Key(), c.clone(iter.Value()))
		}
		return out
	}
	return v
}
