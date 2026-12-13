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
	"fmt"
	"reflect"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/internal/reflplan"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// PipesOrToKeywordOr spells a MySQL / MariaDB || logical OR as the OR keyword.
//
// The parser keeps the source spelling of a || OR (BinaryExpression.PipesOr,
// #781) so formatting MySQL SQL does not change its meaning. A target dialect
// that reads || as concatenation (PostgreSQL, SQLite, Oracle, ...) must get
// OR instead; the transpiler applies this rule for those targets.
//
// MySQL:      SELECT * FROM t WHERE a = 1 || b = 2
// PostgreSQL: SELECT * FROM t WHERE a = 1 OR b = 2
func PipesOrToKeywordOr(stmt ast.Statement) error {
	if stmt == nil {
		return nil
	}
	v := reflect.ValueOf(stmt)
	clearPipesOr(v, reflplan.Of(v.Type()), make(map[uintptr]struct{}))
	return nil
}

var binaryExprType = reflect.TypeFor[ast.BinaryExpression]()

// clearPipesOr walks every exported field reachable from v and clears
// PipesOr on each BinaryExpression. Reflection reaches expressions stored in
// value structs and slices that ast.Walk does not visit; seen guards against
// revisiting shared pointers. Parts whose type cannot hold an interface are
// skipped (reflplan): a BinaryExpression is only ever reached through one.
// Pruned interface-free pointers no longer enter the address-only seen set.
// This can only visit more, never fewer; output could differ from an unpruned
// walk only if a pruned value aliased a rewrite node's address, which the
// parser does not produce. Reachable slot order is unchanged.
func clearPipesOr(v reflect.Value, p *reflplan.Plan, seen map[uintptr]struct{}) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		ptr := v.Pointer()
		if _, ok := seen[ptr]; ok {
			return
		}
		seen[ptr] = struct{}{}
		clearPipesOr(v.Elem(), p.Elem, seen)
	case reflect.Interface:
		if !v.IsNil() {
			e := v.Elem()
			clearPipesOr(e, reflplan.Of(e.Type()), seen)
		}
	case reflect.Struct:
		if p.Type == binaryExprType && v.CanAddr() {
			if bin, ok := v.Addr().Interface().(*ast.BinaryExpression); ok {
				bin.PipesOr = false
			}
		}
		for _, f := range p.Fields {
			clearPipesOr(v.Field(f.Index), f.Plan, seen)
		}
	case reflect.Slice, reflect.Array:
		if !p.Elem.Reach {
			return
		}
		for i := 0; i < v.Len(); i++ {
			clearPipesOr(v.Index(i), p.Elem, seen)
		}
	}
}

// PipesOrForTarget returns PipesOrToKeywordOr for the target, with one extra
// check for SQL Server. T-SQL has a boolean OR only inside a condition and its
// operands must themselves be predicates; MySQL's || also works on values
// (SELECT a || b, WHERE flag || other), where writing OR gives SQL that SQL
// Server rejects. A || OR outside a condition, or with an operand that is not
// a predicate, returns an error instead of invalid SQL.
//
// MySQL:      SELECT * FROM t WHERE a = 1 || b = 2
// SQL Server: SELECT * FROM t WHERE a = 1 OR b = 2
//
// MySQL:      SELECT a || b FROM t   (error for SQL Server)
func PipesOrForTarget(to keywords.SQLDialect) func(ast.Statement) error {
	if to != keywords.DialectSQLServer {
		return PipesOrToKeywordOr
	}
	return func(stmt ast.Statement) error {
		if stmt == nil {
			return nil
		}
		if err := checkPipesOrConditions(stmt, to); err != nil {
			return err
		}
		return PipesOrToKeywordOr(stmt)
	}
}

// checkPipesOrConditions reports a || OR that SQL Server cannot read as OR.
func checkPipesOrConditions(stmt ast.Statement, to keywords.SQLDialect) error {
	cond := make(map[ast.Expression]struct{})
	mark := func(e ast.Expression) {
		if e != nil {
			cond[e] = struct{}{}
		}
	}
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectStatement:
			mark(x.Where)
			mark(x.Having)
			mark(x.Qualify)
			for i := range x.Joins {
				mark(x.Joins[i].Condition)
			}
		case *ast.UpdateStatement:
			mark(x.Where)
		case *ast.DeleteStatement:
			mark(x.Where)
		case *ast.CaseExpression:
			if x.Value == nil {
				for i := range x.WhenClauses {
					mark(x.WhenClauses[i].Condition)
				}
			}
		case ast.Expression:
			// Inspect visits parents first, so the condition set is complete
			// for e's children when e itself is reached.
			if _, in := cond[x]; in {
				switch y := x.(type) {
				case *ast.ParenthesizedExpression:
					mark(y.Expr)
				case *ast.UnaryExpression:
					if y.Operator == ast.Not {
						mark(y.Expr)
					}
				case *ast.BinaryExpression:
					if op := strings.ToUpper(y.Operator); op == "AND" || op == "OR" {
						mark(y.Left)
						mark(y.Right)
					}
				}
			}
		}
		return true
	})
	return rewriteExprs(stmt, func(e ast.Expression) (ast.Expression, error) {
		bin, ok := e.(*ast.BinaryExpression)
		if !ok || bin == nil || !bin.PipesOr || !strings.EqualFold(bin.Operator, "OR") {
			return e, nil
		}
		if _, in := cond[e]; !in {
			return nil, fmt.Errorf("MySQL || used as a value (not in a WHERE, HAVING, ON or CASE WHEN condition) cannot be transpiled to %s", to)
		}
		if !isPredicate(bin.Left) || !isPredicate(bin.Right) {
			return nil, fmt.Errorf("MySQL || on operands that are not comparisons cannot be transpiled to %s", to)
		}
		return e, nil
	})
}

// isPredicate reports whether e is a boolean predicate in T-SQL terms, so it
// can be an operand of OR there.
func isPredicate(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.ParenthesizedExpression:
		return x != nil && isPredicate(x.Expr)
	case *ast.UnaryExpression:
		return x != nil && x.Operator == ast.Not
	case *ast.InExpression, *ast.BetweenExpression, *ast.ExistsExpression:
		return true
	case *ast.BinaryExpression:
		if x == nil {
			return false
		}
		switch strings.ToUpper(x.Operator) {
		case "=", "!=", "<>", "<", ">", "<=", ">=", "LIKE", "NOT LIKE", "ILIKE", "IS", "IS NOT", "AND", "OR":
			return true
		}
	}
	return false
}
