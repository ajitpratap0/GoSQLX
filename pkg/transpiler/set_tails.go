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
	"fmt"
	"reflect"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/internal/reflplan"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Scope of the ORDER BY / LIMIT / OFFSET / FETCH written after a set
// operation (#1050). PostgreSQL, MySQL, MariaDB, Oracle, SQLite, Snowflake,
// BigQuery and Redshift apply them to the whole result. ClickHouse applies
// them to the last SELECT only (ClickHouse 26.11: SELECT 3 AS x UNION ALL
// SELECT 1 ... ORDER BY x LIMIT 1 returns every row of the first SELECT), and
// so does SQL Server for a set operation in a derived table, CTE or subquery
// (SELECT * FROM (SELECT 1 AS a UNION SELECT 3 AS a ORDER BY a OFFSET 0 ROWS
// FETCH NEXT 1 ROWS ONLY) x returns 1 and 3); a top-level SQL Server set
// operation, and the query of an INSERT, apply them to the whole result.
//
// translateSetTails runs before translateNullOrdering and gives the clauses
// the source's scope in the target:
//   - from ClickHouse, and from SQL Server below the top level, clauses that
//     sort or limit the last SELECT move into it as a parenthesized operand:
//     SELECT a FROM t UNION ALL (SELECT a FROM u ORDER BY a LIMIT 1);
//   - to ClickHouse, and to SQL Server below the top level, clauses of the
//     whole set operation sort a derived table, keyed by result column name:
//     SELECT * FROM (SELECT a FROM t UNION ALL SELECT a FROM u) ordered ORDER BY a LIMIT 1.
//
// fixSetOperands later writes a parenthesized operand the target rejects
// as a derived table.
func translateSetTails(stmt ast.Statement, from, to keywords.SQLDialect) (ast.Statement, error) {
	if stmt == nil || from == to || !setTailsNeeded(from, to) {
		return stmt, nil
	}
	w := &setTailWalk{
		from: from, to: to,
		top:  map[*ast.SetOperation]bool{},
		seen: map[uintptr]struct{}{},
		done: map[*ast.SetOperation]struct{}{},
		keys: &nullOrderWalk{
			from: from, to: to,
			construct: "ORDER BY of a set operation: ",
			hint:      "sort by a result column name or position",
		},
	}
	switch x := stmt.(type) {
	case *ast.SetOperation:
		w.top[x] = true
	case *ast.InsertStatement:
		if so, ok := x.Query.(*ast.SetOperation); ok && so != nil {
			w.top[so] = true
		}
	}
	if so, ok := stmt.(*ast.SetOperation); ok && so != nil {
		if wrapped := w.setOp(so); wrapped != nil {
			stmt = wrapped
		}
		if err := w.err(); err != nil {
			return stmt, err
		}
	}
	v := reflect.ValueOf(stmt)
	w.walk(v, reflplan.Of(v.Type()))
	return stmt, w.err()
}

// setTailsNeeded reports whether the source or the target scopes some set
// operation clauses to the last SELECT.
func setTailsNeeded(from, to keywords.SQLDialect) bool {
	return from == dClickHouse || from == dSQLServer || to == dClickHouse || to == dSQLServer
}

type setTailWalk struct {
	from, to keywords.SQLDialect
	top      map[*ast.SetOperation]bool
	seen     map[uintptr]struct{}
	done     map[*ast.SetOperation]struct{}
	keys     *nullOrderWalk // resolves sort keys to result column names and holds the error
}

func (w *setTailWalk) err() error { return w.keys.err }

func (w *setTailWalk) walk(v reflect.Value, p *reflplan.Plan) {
	if w.err() != nil {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		ptr := v.Pointer()
		if _, ok := w.seen[ptr]; ok {
			return
		}
		w.seen[ptr] = struct{}{}
		w.walk(v.Elem(), p.Elem)
	case reflect.Interface:
		if v.IsNil() {
			return
		}
		e := v.Elem()
		if so, ok := e.Interface().(*ast.SetOperation); ok && so != nil {
			if wrapped := w.setOp(so); wrapped != nil {
				rv := reflect.ValueOf(wrapped)
				if !v.CanSet() || !rv.Type().AssignableTo(v.Type()) {
					w.keys.refuse("in this position, whose ORDER BY or row limit has a different scope in " + string(w.to))
					return
				}
				v.Set(rv)
				e = rv
			}
		}
		w.walk(e, reflplan.Of(e.Type()))
	case reflect.Struct:
		if v.CanAddr() && v.Type() == tableRefType {
			tr := v.Addr().Interface().(*ast.TableReference)
			if tr.SetSubquery != nil {
				if wrapped := w.setOp(tr.SetSubquery); wrapped != nil {
					tr.Subquery, tr.SetSubquery = wrapped, nil
				}
			}
		}
		for _, f := range p.Fields {
			w.walk(v.Field(f.Index), f.Plan)
		}
	case reflect.Slice, reflect.Array:
		if !p.Elem.Reach {
			return
		}
		for i := 0; i < v.Len(); i++ {
			w.walk(v.Index(i), p.Elem)
		}
	}
}

// setOp gives the clauses after the set operation s their source scope in
// the target and returns the SELECT to use in place of s, or nil to keep it.
func (w *setTailWalk) setOp(s *ast.SetOperation) *ast.SelectStatement {
	if _, ok := w.done[s]; ok || w.err() != nil {
		return nil
	}
	w.done[s] = struct{}{}
	// An unparenthesized right operand that is itself a set operation (A
	// UNION B INTERSECT C) shares its last SELECT, and the clauses stored on
	// it, with s: only the root of such a chain owns them.
	for r := s; r != nil && !r.RightParenthesized; {
		next, ok := r.Right.(*ast.SetOperation)
		if !ok || next == nil {
			break
		}
		w.done[next] = struct{}{}
		r = next
	}
	top := w.top[s]
	// Source: clauses that belong to the last SELECT move into it. A SQL
	// Server subquery accepts ORDER BY only with OFFSET / FETCH.
	if w.from == dClickHouse || (w.from == dSQLServer && !top) {
		if parent := lastParent(s); parent != nil {
			last, _ := parent.Right.(*ast.SelectStatement)
			if last != nil && (len(last.OrderBy) > 0 || hasRowLimit(last)) &&
				(w.from == dClickHouse || hasRowLimit(last)) {
				parent.RightParenthesized = true
			}
		}
	}
	// Target: clauses of the whole operation sort a derived table.
	if w.to == dClickHouse || (w.to == dSQLServer && !top) {
		var view *ast.SelectStatement
		if s.Tail != nil {
			view = s.Tail.Select()
		} else {
			view = lastSelect(s)
		}
		if view == nil {
			return nil
		}
		if (w.to == dClickHouse && (len(view.OrderBy) > 0 || hasRowLimit(view))) ||
			(w.to == dSQLServer && hasRowLimit(view)) {
			return w.wrap(s)
		}
	}
	return nil
}

// wrap returns SELECT * FROM (<s>) ordered <the clauses after s>, each sort
// key spelled as the result column it sorts.
func (w *setTailWalk) wrap(s *ast.SetOperation) *ast.SelectStatement {
	first := firstSelect(s)
	if first == nil {
		return nil
	}
	if w.to == dSQLServer {
		// A SQL Server derived table needs a unique name for every column (Msg 8155).
		if why := derivedColumnsUnnamed(first.Columns); why != "" {
			w.keys.refuse("in a subquery whose " + why + " (SQL Server sorts it as a derived table, whose columns need names)")
			return nil
		}
	}
	var tail *ast.QueryTail
	if s.Tail != nil {
		tail, s.Tail = s.Tail, nil
	} else {
		last := lastSelect(s)
		tail = ast.QueryTailFrom(last)
		clearTail(last)
	}
	outer := tail.Select()
	outer.With, first.With = first.With, nil
	s.LeftWithHoisted = false
	outer.Columns = []ast.Expression{&ast.Identifier{Name: "*"}}
	outer.From = []ast.TableReference{{SetSubquery: s, Alias: derivedAlias}}
	ctx := &selectCtx{cols: first.Columns, byName: true, derived: true}
	if len(outer.OrderBy) > 0 {
		keys := make([]ast.OrderByExpression, len(outer.OrderBy))
		for i, it := range outer.OrderBy {
			it.Expression = w.resultName(it.Expression, ctx)
			if w.err() != nil {
				return nil
			}
			keys[i] = it
		}
		outer.OrderBy = keys
	}
	return outer
}

// resultName returns the sort key e as the name of the result column it
// sorts; a position of an unnamed column stays a position.
func (w *setTailWalk) resultName(e ast.Expression, ctx *selectCtx) ast.Expression {
	if lit, ok := e.(*ast.LiteralValue); ok && lit != nil {
		target, alias, resolved := resolveSelectItem(e, ctx.cols)
		switch {
		case alias != nil:
			return &ast.Identifier{Name: alias.Alias, Quotes: alias.AliasQuote}
		case resolved:
			if id, isID := target.(*ast.Identifier); isID && id != nil {
				return columnName(id)
			}
		}
		return e
	}
	return w.keys.resultColumn(e, ctx)
}

// lastParent returns the set operation whose unparenthesized right operand
// is the last SELECT of s (see lastSelect), or nil.
func lastParent(s *ast.SetOperation) *ast.SetOperation {
	for s != nil && !s.RightParenthesized {
		switch r := s.Right.(type) {
		case *ast.SelectStatement:
			return s
		case *ast.SetOperation:
			s = r
		default:
			return nil
		}
	}
	return nil
}

// hasRowLimit reports whether s has a LIMIT, OFFSET or FETCH clause.
func hasRowLimit(s *ast.SelectStatement) bool {
	if s == nil {
		return false
	}
	if s.Limit != nil || s.Offset != nil || s.Fetch != nil {
		return true
	}
	x := s.Extras
	return x != nil && (x.LimitExpr != nil || x.OffsetExpr != nil)
}

// operandAlias names the derived table a set-operation operand is written as.
const operandAlias = "operand"

// fixSetOperands rewrites the parenthesized set-operation operands the target
// rejects, after the rules have settled their row limits:
//   - SQLite has no parenthesized operand: it becomes a derived table,
//     SELECT * FROM (<operand>) operand.
//   - SQL Server and Redshift reject an ORDER BY or row limit in one: an
//     operand with a row limit becomes a derived table.
//   - SQL Server, Redshift and Oracle reject (Oracle: ORA-00907) an ORDER BY
//     without a row limit there. It orders rows of one operand, whose place
//     in the result no engine defines, so it is dropped.
func fixSetOperands(stmt ast.Statement, from, to keywords.SQLDialect) error {
	if err := setQuantifiers(stmt, from, to); err != nil {
		return err
	}
	switch to {
	case dSQLServer, dSQLite, dOracle, keywords.DialectRedshift:
	default:
		return nil
	}
	var err error
	// Operands that do not hold the first SELECT of their set operation: the
	// names of their columns do not name the result.
	notFirst := map[ast.Statement]bool{}
	ast.Inspect(stmt, func(n ast.Node) bool {
		if err != nil {
			return false
		}
		s, ok := n.(*ast.SetOperation)
		if !ok || s == nil {
			return true
		}
		for _, right := range []bool{false, true} {
			slot := &s.Left
			if right {
				slot = &s.Right
			}
			first := !right && !notFirst[s]
			if ast.SetOperandNeedsParens(s, right, string(to)) {
				if err = fixOperand(slot, s, right, first, to); err != nil {
					return false
				}
			}
			if !first {
				notFirst[*slot] = true
			}
		}
		return true
	})
	return err
}

func fixOperand(slot *ast.Statement, s *ast.SetOperation, right, first bool, to keywords.SQLDialect) error {
	switch op := (*slot).(type) {
	case *ast.SelectStatement:
		if op == nil {
			return nil
		}
		order := len(op.OrderBy) > 0
		limited := hasRowLimit(op) || op.Top != nil
		switch {
		case to == dSQLite, limited && to == keywords.DialectRedshift, limited && order && to == dSQLServer:
			if to == dSQLServer && !first {
				// A SQL Server derived table needs a unique name for every
				// column (Msg 8155); this operand's names name nothing.
				op.Columns = nameColumns(op.Columns)
			}
			if to == dSQLServer {
				if why := derivedColumnsUnnamed(op.Columns); why != "" {
					return &UnsupportedConstructError{
						Construct: "ORDER BY of a set-operation operand whose " + why,
						Target:    to,
						Hint:      "name every column of the operand; SQL Server sorts it as a derived table",
					}
				}
			}
			*slot = derivedOperand(op, nil, s, right)
		case order && !limited:
			op.OrderBy = nil
		}
	case *ast.SetOperation:
		if op == nil {
			return nil
		}
		if to == dSQLite {
			*slot = derivedOperand(nil, op, s, right)
			return nil
		}
		if op.Tail == nil || len(op.Tail.OrderBy) == 0 {
			return nil
		}
		view := op.Tail.Select()
		if hasRowLimit(view) {
			if to == keywords.DialectRedshift {
				*slot = derivedOperand(nil, op, s, right)
			}
			return nil
		}
		op.Tail.OrderBy = nil
	}
	return nil
}

// derivedOperand returns SELECT * FROM (<sel or set>) operand, the operand of
// s written without parentheses. A WITH clause written before a parenthesized
// left operand scopes the whole set operation and moves to the new SELECT.
func derivedOperand(sel *ast.SelectStatement, set *ast.SetOperation, s *ast.SetOperation, right bool) *ast.SelectStatement {
	outer := &ast.SelectStatement{Columns: []ast.Expression{&ast.Identifier{Name: "*"}}}
	first := sel
	if set != nil {
		first = firstSelect(set)
		outer.From = []ast.TableReference{{SetSubquery: set, Alias: operandAlias}}
	} else {
		outer.From = []ast.TableReference{{Subquery: sel, Alias: operandAlias}}
	}
	if right {
		s.RightParenthesized = false
	} else {
		if s.LeftWithHoisted && first != nil {
			outer.With, first.With = first.With, nil
		}
		s.LeftParenthesized, s.LeftWithHoisted = false, false
	}
	return outer
}

// nameColumns returns cols with an alias c1, c2, ... (by position) on every
// unnamed expression and every repeated name.
func nameColumns(cols []ast.Expression) []ast.Expression {
	if derivedColumnsUnnamed(cols) == "" {
		return cols
	}
	taken := map[string]struct{}{}
	for _, c := range cols {
		if name := columnNameOf(c); name != "" {
			taken[strings.ToLower(name)] = struct{}{}
		}
	}
	out := make([]ast.Expression, len(cols))
	seen := map[string]struct{}{}
	for i, c := range cols {
		name := columnNameOf(c)
		_, dup := seen[strings.ToLower(name)]
		if isStarItem(c) || (name != "" && !dup) {
			if name != "" {
				seen[strings.ToLower(name)] = struct{}{}
			}
			out[i] = c
			continue
		}
		alias := fmt.Sprintf("c%d", i+1)
		for n := 1; ; n++ {
			if _, used := taken[strings.ToLower(alias)]; !used {
				break
			}
			alias = fmt.Sprintf("c%d_%d", i+1, n)
		}
		taken[strings.ToLower(alias)] = struct{}{}
		seen[strings.ToLower(alias)] = struct{}{}
		expr := c
		if a, ok := c.(*ast.AliasedExpression); ok && a != nil {
			expr = a.Expr
		}
		out[i] = &ast.AliasedExpression{Expr: expr, Alias: alias}
	}
	return out
}

// columnNameOf returns the name a select-list item gives its column, or "".
func columnNameOf(c ast.Expression) string {
	switch x := c.(type) {
	case *ast.Identifier:
		if x != nil && x.Name != "*" {
			return x.Name
		}
	case *ast.AliasedExpression:
		if x != nil {
			return x.Alias
		}
	}
	return ""
}

// setQuantifiers writes the quantifier of each set operator the way the
// target reads it with the source's meaning. A bare UNION, INTERSECT or
// EXCEPT removes duplicates in every engine but ClickHouse, which rejects a
// bare UNION and reads a bare INTERSECT or EXCEPT as INTERSECT ALL / EXCEPT
// ALL (intersect_default_mode and except_default_mode are ALL on ClickHouse
// 26.11: (1, 1, 2) INTERSECT (1, 1) is 2 rows there, 1 on PostgreSQL). So:
//   - to ClickHouse, a bare operator gets DISTINCT;
//   - from ClickHouse, a bare INTERSECT or EXCEPT gets ALL, and is refused for
//     a target without INTERSECT ALL / EXCEPT ALL;
//   - SQL Server and SQLite get no DISTINCT (UNION DISTINCT is a syntax error
//     there) and BigQuery always gets it (a bare UNION is a syntax error).
func setQuantifiers(stmt ast.Statement, from, to keywords.SQLDialect) error {
	var err error
	ast.Inspect(stmt, func(n ast.Node) bool {
		s, ok := n.(*ast.SetOperation)
		if !ok || s == nil || err != nil {
			return err == nil
		}
		op, known := ast.SetOperatorSQL(s.Operator)
		if !known || s.All {
			return true
		}
		multiset := strings.EqualFold(op, "INTERSECT") || strings.EqualFold(op, "EXCEPT")
		switch {
		case from == dClickHouse && to != dClickHouse && multiset && !s.Distinct:
			if !setAllQuantifier(to) {
				err = fmt.Errorf("ClickHouse %s without DISTINCT keeps duplicate rows (%s ALL), which %s has no form for; write %s DISTINCT if duplicates do not matter",
					op, op, to, op)
				return false
			}
			s.All = true
			return true
		case to == dClickHouse && from != dClickHouse:
			s.Distinct = true
		case to == dSQLServer || to == dSQLite:
			s.Distinct = false
		case to == keywords.DialectBigQuery:
			s.Distinct = true
		}
		return true
	})
	return err
}

// setAllQuantifier reports whether d has INTERSECT ALL and EXCEPT ALL (checked
// on PostgreSQL 17, MySQL 8.4, MariaDB 11 and Oracle 23ai; SQL Server,
// SQLite, Snowflake, BigQuery and Redshift have neither).
func setAllQuantifier(d keywords.SQLDialect) bool {
	switch d {
	case dPostgres, dMySQL, dMariaDB, dOracle, dClickHouse, keywords.DialectGeneric:
		return true
	}
	return false
}
