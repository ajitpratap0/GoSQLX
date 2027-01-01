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
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// walkExpr calls fn for each *ast.Identifier held in an interface slot under
// v, outside subqueries and lambdas. parent is the nearest node pointer above
// the slot, or nil when v is the slot itself. fn reports whether it replaced
// the identifier.
func walkExpr(v reflect.Value, fn func(parent any, slot reflect.Value, id *ast.Identifier) bool) {
	walkExprIn(nil, v, fn)
}

func walkExprIn(parent any, v reflect.Value, fn func(parent any, slot reflect.Value, id *ast.Identifier) bool) {
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return
		}
		e := v.Elem()
		if id, ok := e.Interface().(*ast.Identifier); ok {
			if v.CanSet() {
				fn(parent, v, id)
			}
			return
		}
		walkExprIn(parent, e, fn)
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		switch n := v.Interface().(type) {
		case *ast.SelectStatement, *ast.SetOperation:
			return // a subquery resolves its own names
		case *ast.BinaryExpression:
			if n.Lambda || n.Operator == "->" {
				return // lambda parameters shadow the aliases
			}
		}
		walkExprIn(v.Interface(), v.Elem(), fn)
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			if t.Field(i).IsExported() {
				walkExprIn(parent, v.Field(i), fn)
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			walkExprIn(parent, v.Index(i), fn)
		}
	}
}

// setSlot stores e in the interface slot, if its type allows it.
func setSlot(slot reflect.Value, e ast.Expression) bool {
	rv := reflect.ValueOf(e)
	if !rv.IsValid() || !rv.Type().AssignableTo(slot.Type()) {
		return false
	}
	slot.Set(rv)
	return true
}

// groupUnder returns the copy of an aliased expression, parenthesized when the
// operator it is substituted into would otherwise take only part of it: with
// a OR b AS x, NOT x is NOT (a OR b).
func groupUnder(parent any, e ast.Expression) ast.Expression {
	switch p := parent.(type) {
	case *ast.UnaryExpression:
		if p.Operator != ast.Not {
			// -x of x = a + b negates the sum.
			if _, ok := e.(*ast.BinaryExpression); ok {
				return &ast.ParenthesizedExpression{Expr: e}
			}
		}
	case *ast.BinaryExpression, *ast.BetweenExpression, *ast.InExpression, *ast.IsPredicateExpression:
	case *ast.CastExpression:
	default:
		return e
	}
	return rules.IsNullOperand(e)
}

// exprKinds reports whether e holds an aggregate, a window function or a
// subquery (outside subqueries).
func exprKinds(e ast.Expression) (agg, win, sub bool) {
	if e == nil {
		return
	}
	ast.Inspect(e, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectStatement, *ast.SetOperation:
			sub = true
			return false
		case *ast.FunctionCall:
			if n == nil {
				return true
			}
			if n.Over != nil {
				win = true
			}
			if isAggregateName(n.Name) || n.Filter != nil || len(n.WithinGroup) > 0 {
				agg = true
			}
		}
		return true
	})
	return
}

// constantGroupKey reports whether e, written as a GROUP BY key for target to,
// would not group by its value: a literal (with sign or parentheses) is a
// select-list position in PostgreSQL, MySQL, MariaDB and SQLite (ClickHouse
// reads GROUP BY 1 as one too) and not a valid key in the others, and SQL
// Server rejects any key that names no column (error 164).
func constantGroupKey(e ast.Expression, to keywords.SQLDialect) bool {
unwrap:
	for {
		switch x := e.(type) {
		case *ast.ParenthesizedExpression:
			if x == nil {
				return false
			}
			e = x.Expr
		case *ast.UnaryExpression:
			if x == nil || (x.Operator != ast.Minus && x.Operator != ast.Plus) {
				break unwrap
			}
			e = x.Expr
		case *ast.LiteralValue:
			return x != nil
		default:
			break unwrap
		}
	}
	if to != dSQLServer {
		return false
	}
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Identifier); ok && id != nil && id.Name != "" {
			found = true
		}
		return !found
	})
	return !found
}

// clickHouseCombinators are the ClickHouse aggregate function combinator
// suffixes (countIf, sumArray, uniqMerge, ...).
var clickHouseCombinators = []string{"if", "array", "map", "state", "merge", "mergestate",
	"ornull", "ordefault", "distinct", "foreach", "resample", "simplestate", "argmin", "argmax"}

// clickHouseAggregatePrefixes are ClickHouse aggregate families named by a
// prefix (quantileExact, uniqCombined, groupArrayMovingSum, ...).
var clickHouseAggregatePrefixes = []string{"quantile", "uniq", "grouparray", "groupbit", "groupuniqarray",
	"topk", "summap", "minmap", "maxmap", "stddev", "var", "covar", "corr", "median", "argm", "any",
	"sumwithoverflow", "sumkahan", "avgweighted", "entropy", "skew", "kurt", "histogram", "sequence",
	"windowfunnel", "retention", "simplelinearregression", "stochastic", "categoricalinformationvalue",
	"maxintersections", "deltasum", "sparkbar", "first_value", "last_value", "exponentialmovingaverage"}

// isAggregateName reports whether name is an aggregate function: a standard
// one, or a ClickHouse one with any combinator suffixes.
func isAggregateName(name string) bool {
	// The common names need no lower-case copy.
	var low [16]byte
	if len(name) <= len(low) {
		for i := range len(name) {
			low[i] = name[i] | 0x20
		}
		if _, ok := aggregateNames[string(low[:len(name)])]; ok {
			return true
		}
	}
	n := strings.ToLower(name)
	for {
		if _, ok := aggregateNames[n]; ok {
			return true
		}
		for _, p := range clickHouseAggregatePrefixes {
			if strings.HasPrefix(n, p) {
				return true
			}
		}
		trimmed := false
		for _, c := range clickHouseCombinators {
			if len(n) > len(c) && strings.HasSuffix(n, c) {
				n = n[:len(n)-len(c)]
				trimmed = true
				break
			}
		}
		if !trimmed {
			return false
		}
	}
}
