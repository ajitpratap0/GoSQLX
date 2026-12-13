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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Select-list aliases as GROUP BY keys (#1042).
//
// SQL Server cannot read a select-list alias in GROUP BY (error 207,
// "Invalid column name"), so an alias key is written as the expression it
// names. ClickHouse reads a name that is both an alias and a column as the
// alias (prefer_column_name_to_alias is off by default), where every other
// engine reads the column, so a ClickHouse alias key is written as its
// expression. Both were checked on the live engines.
//
// Other sources read such a name as the column, so their key stays when the
// name may be a column of the SELECT: it is used as one in the select list,
// WHERE, HAVING, a join condition or another GROUP BY expression, or the
// select list holds a *. A ClickHouse alias key is rewritten for a target
// other than SQL Server only in that case, since the target reads a name
// that is only an alias as the alias too. A key is also left as written
// when the alias names an expression that cannot be a GROUP BY key (an
// aggregate, a window function, a subquery, or no column at all): there the
// source can only have meant a column.

// aliasKeysRewritten reports whether alias keys are written as their
// expressions from source from to target to.
func aliasKeysRewritten(from, to keywords.SQLDialect) bool {
	return to == dSQLServer || from == dClickHouse
}

// substituteAliasKeys writes each GROUP BY key of s that names a select-list
// alias as a copy of the aliased expression, at the top level and inside
// ROLLUP(), CUBE(), GROUPING SETS and row values.
func substituteAliasKeys(s *ast.SelectStatement, from, to keywords.SQLDialect) {
	if !aliasKeysRewritten(from, to) || len(s.GroupBy) == 0 {
		return
	}
	var aliases []*ast.AliasedExpression
	for _, c := range s.Columns {
		if a, ok := c.(*ast.AliasedExpression); ok && a != nil && a.Alias != "" && a.Expr != nil {
			aliases = append(aliases, a)
		}
	}
	if len(aliases) == 0 || !hasAliasKey(s.GroupBy, aliases, from) {
		return
	}
	sub := aliasSubstituter{aliases: aliases, from: from, to: to, columns: selectColumnNames(s)}
	sub.keys(s.GroupBy)
}

type aliasSubstituter struct {
	aliases  []*ast.AliasedExpression
	from, to keywords.SQLDialect
	// columns holds the lower-cased names used as columns in the SELECT,
	// and "*" when any name may be one.
	columns map[string]struct{}
}

// keys substitutes the alias keys of list in place.
func (a *aliasSubstituter) keys(list []ast.Expression) {
	for i, k := range list {
		switch k := k.(type) {
		case *ast.RollupExpression:
			if k != nil {
				a.keys(k.Expressions)
			}
		case *ast.CubeExpression:
			if k != nil {
				a.keys(k.Expressions)
			}
		case *ast.GroupingSetsExpression:
			if k != nil {
				for _, set := range k.Sets {
					a.keys(set)
				}
			}
		case *ast.TupleExpression:
			if k != nil {
				a.keys(k.Expressions)
			}
		case *ast.Identifier:
			if e := a.replacement(k); e != nil {
				list[i] = e
			}
		}
	}
}

// replacement returns a copy of the expression the alias key id names, or
// nil when id stays as written.
func (a *aliasSubstituter) replacement(id *ast.Identifier) ast.Expression {
	al := aliasFor(id, a.aliases, a.from)
	if al == nil {
		return nil
	}
	if x, ok := al.Expr.(*ast.Identifier); ok && x != nil && x.Table == "" &&
		(x.Name == id.Name || a.from != dClickHouse && strings.EqualFold(x.Name, id.Name)) {
		return nil // a AS a: the key already names the column
	}
	_, star := a.columns["*"]
	_, column := a.columns[strings.ToLower(id.Name)]
	maybeColumn := star || column
	switch {
	case a.from == dClickHouse:
		// The alias wins in ClickHouse; another target reads the alias
		// too unless the name may also be a column.
		if a.to != dSQLServer && !maybeColumn {
			return nil
		}
	case maybeColumn:
		return nil // the source reads the column
	}
	if !groupableAliasExpr(al, a.aliases) {
		return nil
	}
	c, ok := cloneExpression(al.Expr)
	if !ok {
		return nil
	}
	return c
}

// hasAliasKey reports whether a bare key of list (at any depth) names one
// of aliases; it keeps statements without one free of the column scan.
func hasAliasKey(list []ast.Expression, aliases []*ast.AliasedExpression, from keywords.SQLDialect) bool {
	for _, k := range list {
		switch k := k.(type) {
		case *ast.RollupExpression:
			if k != nil && hasAliasKey(k.Expressions, aliases, from) {
				return true
			}
		case *ast.CubeExpression:
			if k != nil && hasAliasKey(k.Expressions, aliases, from) {
				return true
			}
		case *ast.GroupingSetsExpression:
			if k != nil {
				for _, set := range k.Sets {
					if hasAliasKey(set, aliases, from) {
						return true
					}
				}
			}
		case *ast.TupleExpression:
			if k != nil && hasAliasKey(k.Expressions, aliases, from) {
				return true
			}
		case *ast.Identifier:
			if aliasFor(k, aliases, from) != nil {
				return true
			}
		}
	}
	return false
}

// aliasFor returns the one alias the unqualified key id names, or nil (no
// alias, or several of that name, which is ambiguous).
func aliasFor(id *ast.Identifier, aliases []*ast.AliasedExpression, from keywords.SQLDialect) *ast.AliasedExpression {
	if id == nil || id.Table != "" || id.Name == "" || id.Name == "*" {
		return nil
	}
	idQuoted := id.Quoted || id.QuoteStyle != 0 || id.Quotes != 0
	var found *ast.AliasedExpression
	for _, al := range aliases {
		same := id.Name == al.Alias
		// ClickHouse names are case-sensitive; elsewhere an undelimited
		// name matches in any letter case.
		if !same && from != dClickHouse && !idQuoted && al.AliasQuote == 0 {
			same = strings.EqualFold(id.Name, al.Alias)
		}
		if !same {
			continue
		}
		if found != nil {
			return nil
		}
		found = al
	}
	return found
}

// selectColumnNames returns the lower-cased names s uses as columns outside
// its bare GROUP BY keys and ORDER BY (where an alias wins), and "*" when the
// select list holds * or t.*. Subqueries are not entered.
func selectColumnNames(s *ast.SelectStatement) map[string]struct{} {
	names := map[string]struct{}{}
	visit := func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectStatement, *ast.SetOperation:
			return false
		case *ast.Identifier:
			// The * of COUNT(*) names no column.
			if n != nil && n.Name != "" && n.Name != "*" {
				names[strings.ToLower(n.Name)] = struct{}{}
			}
		}
		return true
	}
	inspect := func(e ast.Expression) {
		if e != nil {
			ast.Inspect(e, visit)
		}
	}
	for _, c := range s.Columns {
		if id, ok := c.(*ast.Identifier); ok && id != nil && id.Name == "*" {
			names["*"] = struct{}{}
		}
		inspect(c)
	}
	inspect(s.Where)
	inspect(s.Having)
	for i := range s.Joins {
		inspect(s.Joins[i].Condition)
		for _, u := range s.Joins[i].Using {
			inspect(u)
		}
	}
	var keys func(list []ast.Expression)
	keys = func(list []ast.Expression) {
		for _, k := range list {
			switch k := k.(type) {
			case *ast.Identifier:
				// a bare key is what is being resolved
			case *ast.RollupExpression:
				if k != nil {
					keys(k.Expressions)
				}
			case *ast.CubeExpression:
				if k != nil {
					keys(k.Expressions)
				}
			case *ast.GroupingSetsExpression:
				if k != nil {
					for _, set := range k.Sets {
						keys(set)
					}
				}
			case *ast.TupleExpression:
				if k != nil {
					keys(k.Expressions)
				}
			default:
				inspect(k)
			}
		}
	}
	keys(s.GroupBy)
	return names
}

// aggregateNames are the standard aggregate functions; an alias of one
// cannot be a GROUP BY key.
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

// groupableAliasExpr reports whether al's expression can be written as a
// GROUP BY key: it refers to a column, and holds no aggregate, window
// function, subquery or other select-list alias.
func groupableAliasExpr(al *ast.AliasedExpression, aliases []*ast.AliasedExpression) bool {
	column, ok := false, true
	ast.Inspect(al.Expr, func(n ast.Node) bool {
		if !ok {
			return false
		}
		switch n := n.(type) {
		case *ast.SelectStatement, *ast.SetOperation:
			ok = false
		case *ast.FunctionCall:
			if n == nil {
				return true
			}
			if _, agg := aggregateNames[strings.ToLower(n.Name)]; agg || n.Over != nil || n.Filter != nil || len(n.WithinGroup) > 0 {
				ok = false
			}
		case *ast.Identifier:
			if n == nil || n.Name == "" {
				return true
			}
			column = true
			if n.Table != "" {
				return true
			}
			for _, other := range aliases {
				if other != al && strings.EqualFold(other.Alias, n.Name) {
					ok = false
				}
			}
		}
		return ok
	})
	return ok && column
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
