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

// Expression copies for the ClickHouse alias references (#1042,
// clickhouse_alias.go).
//
// A bare GROUP BY key that names a select-list alias is copied as written
// from every other source. PostgreSQL, MySQL, MariaDB, SQLite and Oracle read
// such a name as a column of the FROM tables first (live: PostgreSQL 17,
// MySQL 8.4), and transpile cannot see the tables, so writing the aliased
// expression would change the grouping whenever a table has a column of that
// name. Copied, the key means the same column in SQL Server, or fails there
// (error 207) when the source meant the alias.

// aggregateNames are the standard aggregate functions (and a few ClickHouse
// ones); an alias of one cannot be a GROUP BY key (isAggregateName).
var aggregateNames = map[string]struct{}{
	"count": {}, "sum": {}, "avg": {}, "min": {}, "max": {}, "array_agg": {},
	"string_agg": {}, "listagg": {}, "group_concat": {}, "stddev": {},
	"stddev_pop": {}, "stddev_samp": {}, "variance": {}, "var_pop": {},
	"var_samp": {}, "bit_and": {}, "bit_or": {}, "bool_and": {}, "bool_or": {},
	"every": {}, "json_agg": {}, "jsonb_agg": {}, "json_arrayagg": {},
	"json_objectagg": {}, "percentile_cont": {}, "percentile_disc": {},
	"count_big": {}, "checksum_agg": {}, "grouping": {}, "grouping_id": {},
	"any_value": {}, "median": {}, "mode": {}, "corr": {}, "covar_pop": {},
	"covar_samp": {}, "uniq": {}, "uniqexact": {}, "grouparray": {},
	"argmax": {}, "argmin": {},
}

var literalPtrType = reflect.TypeFor[*ast.LiteralValue]()

// cloneExpression returns a deep copy of e that shares no node with it, so
// both can be released to the pools. It reports false, and the caller keeps
// the original form, when e holds a value it cannot copy safely (a map, a
// channel, a function or an unexported reference).
func cloneExpression(e ast.Expression) (ast.Expression, bool) {
	v, ok := cloneValue(reflect.ValueOf(e))
	if !ok || !v.IsValid() {
		return nil, false
	}
	c, ok := v.Interface().(ast.Expression)
	return c, ok
}

func cloneValue(v reflect.Value) (reflect.Value, bool) {
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return v, true
		}
		c, ok := cloneValue(v.Elem())
		if !ok {
			return v, false
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(c)
		return out, true
	case reflect.Pointer:
		if v.IsNil() {
			return v, true
		}
		if v.Type() == literalPtrType {
			return reflect.ValueOf(cloneLiteral(v.Interface().(*ast.LiteralValue))), true
		}
		n := reflect.New(v.Type().Elem())
		c, ok := cloneValue(v.Elem())
		if !ok {
			return v, false
		}
		n.Elem().Set(c)
		return n, true
	case reflect.Struct:
		n := reflect.New(v.Type()).Elem()
		n.Set(v)
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			f := n.Field(i)
			if !t.Field(i).IsExported() {
				if !shallowSafe(f) {
					return v, false
				}
				continue
			}
			c, ok := cloneValue(f)
			if !ok {
				return v, false
			}
			f.Set(c)
		}
		return n, true
	case reflect.Slice:
		if v.IsNil() {
			return v, true
		}
		n := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			c, ok := cloneValue(v.Index(i))
			if !ok {
				return v, false
			}
			n.Index(i).Set(c)
		}
		return n, true
	case reflect.Array:
		n := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			c, ok := cloneValue(v.Index(i))
			if !ok {
				return v, false
			}
			n.Index(i).Set(c)
		}
		return n, true
	case reflect.Map, reflect.Chan, reflect.Func, reflect.UnsafePointer:
		return v, v.IsNil()
	}
	return v, true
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
