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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// firstSelect returns the first SELECT of a set operation, or nil.
func firstSelect(s *ast.SetOperation) *ast.SelectStatement {
	var left ast.Statement = s
	for {
		switch x := left.(type) {
		case *ast.SetOperation:
			if x == nil {
				return nil
			}
			left = x.Left
		case *ast.SelectStatement:
			return x
		default:
			return nil
		}
	}
}

// selectCtx describes the SELECT an ORDER BY list sorts; nil for a window,
// aggregate or other ORDER BY, where a key is an expression and an integer is
// a constant.
type selectCtx struct {
	cols     []ast.Expression // the select list naming positions and aliases
	distinct bool
	// byName reports that the ORDER BY sees only the result column names: it
	// sorts a set operation, or the derived table wrapping a query.
	byName bool
	// derived reports that the ORDER BY sorts the derived table a query was
	// wrapped in, where only the result column names bind: every key is
	// rewritten to the name of the column it sorts.
	derived bool
}

// setOrderBy returns the ORDER BY that sorts the whole set operation s: its
// tail, or the clause the parser stores on its last, unparenthesized SELECT.
func setOrderBy(s *ast.SetOperation) []ast.OrderByExpression {
	if s.Tail != nil {
		return s.Tail.OrderBy
	}
	if last := lastSelect(s); last != nil {
		return last.OrderBy
	}
	return nil
}

// lastSelect returns the last SELECT of the set operation s when no
// parentheses close before it (A UNION B INTERSECT C stores the ORDER BY of
// the whole operation on C), or nil.
func lastSelect(s *ast.SetOperation) *ast.SelectStatement {
	for s != nil && !s.RightParenthesized {
		switch r := s.Right.(type) {
		case *ast.SelectStatement:
			return r
		case *ast.SetOperation:
			s = r
		default:
			return nil
		}
	}
	return nil
}

// needsKey reports whether a target without NULLS FIRST/LAST needs a CASE key
// before the item.
func (w *nullOrderWalk) needsKey(it ast.OrderByExpression, ctx *selectCtx) bool {
	if !w.caseKey || it.Expression == nil || it.UsingOperator != "" || it.WithFill != nil || constantKey(it.Expression, ctx) {
		return false
	}
	want, ok := w.wantFirst(it)
	if !ok {
		return false
	}
	targetFirst, _ := defaultNullsFirst(w.to, it.Ascending)
	return targetFirst != want
}

// wantFirst returns the source's placement of the item's NULLs.
func (w *nullOrderWalk) wantFirst(it ast.OrderByExpression) (first, ok bool) {
	if it.NullsFirst != nil {
		return *it.NullsFirst, true
	}
	return defaultNullsFirst(w.from, it.Ascending)
}

// wrapSetIfNeeded returns the derived-table form of the set operation s when
// its ORDER BY needs a CASE key and the target (SQL Server) accepts only
// select-list items there, or nil.
func (w *nullOrderWalk) wrapSetIfNeeded(s *ast.SetOperation) *ast.SelectStatement {
	if w.to != dSQLServer || w.err != nil {
		return nil
	}
	first := firstSelect(s)
	if first == nil {
		return nil
	}
	ctx := &selectCtx{cols: first.Columns, byName: true}
	need := false
	for _, it := range setOrderBy(s) {
		need = need || w.needsKey(it, ctx)
	}
	if !need {
		return nil
	}
	if why := derivedColumnsUnnamed(first.Columns); why != "" {
		w.refuse("on a set operation whose " + why + " (SQL Server sorts a set operation only by select-list items)")
		return nil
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
	ctx.derived = true
	outer.OrderBy = w.items(tail.OrderBy, ctx)
	w.done[outer] = struct{}{}
	return outer
}

// distinctNeedsWrap reports whether a CASE key of a SELECT DISTINCT's ORDER
// BY cannot stay in it: SQL Server allows only select-list items there (Msg
// 145), MySQL only columns that are themselves selected (error 3065).
func (w *nullOrderWalk) distinctNeedsWrap(list []ast.OrderByExpression, ctx *selectCtx) bool {
	if w.to != dSQLServer && w.to != dMySQL {
		return false
	}
	for _, it := range list {
		if !w.needsKey(it, ctx) {
			continue
		}
		if w.to == dSQLServer {
			return true
		}
		target, _, resolved := resolveSelectItem(it.Expression, ctx.cols)
		if !resolved {
			target = it.Expression
		}
		if !isBareColumn(target) {
			return true
		}
	}
	return false
}

// derivedAlias names the derived table a query is wrapped in to sort it.
const derivedAlias = "ordered"

// wrapSelect turns the SELECT DISTINCT s, in place, into
// SELECT * FROM (<s without its ORDER BY and row limit>) ordered ORDER BY ...
func (w *nullOrderWalk) wrapSelect(s *ast.SelectStatement) {
	if s.Top != nil || s.For != nil || len(s.Settings) > 0 || hasTrailingExtras(s.Extras) {
		w.refuse("in a SELECT DISTINCT with TOP, FOR, INTO or a trailing dialect clause")
		return
	}
	if why := derivedColumnsUnnamed(s.Columns); why != "" {
		w.refuse("in a SELECT DISTINCT whose " + why)
		return
	}
	tail := ast.QueryTailFrom(s)
	inner := new(ast.SelectStatement)
	*inner = *s
	if s.Extras != nil {
		x := *s.Extras
		inner.Extras = &x
	}
	clearTail(inner)
	inner.With = nil
	outer := tail.Select()
	outer.With = s.With
	outer.Pos = s.Pos
	outer.Columns = []ast.Expression{&ast.Identifier{Name: "*"}}
	outer.From = []ast.TableReference{{Subquery: inner, Alias: derivedAlias}}
	outer.OrderBy = w.items(tail.OrderBy, &selectCtx{cols: inner.Columns, byName: true, derived: true})
	*s = *outer
	w.done[s] = struct{}{}
}

// hasTrailingExtras reports dialect clauses that belong to the outermost
// query and so cannot move into a derived table.
func hasTrailingExtras(x *ast.SelectExtras) bool {
	return x != nil && (x.Into != nil || x.Interpolate != nil || x.LimitBy != nil || x.ForOutput != nil ||
		len(x.QueryHints) > 0 || x.OutputFormat != "" || x.RowsExamined != nil || x.Procedure != nil || x.OrderSiblings)
}

// clearTail removes the ORDER BY and row-limit clauses from s.
func clearTail(s *ast.SelectStatement) {
	s.OrderBy, s.Limit, s.Offset, s.Fetch = nil, nil, nil, nil
	if s.Extras != nil {
		s.Extras.LimitExpr, s.Extras.OffsetExpr = nil, nil
		s.Extras.LimitAll, s.Extras.OffsetRows, s.Extras.LimitWithTies = false, false, false
	}
}

// derivedColumnsUnnamed explains why cols cannot be the columns of a derived
// table (an unnamed expression or a repeated name), or returns "".
func derivedColumnsUnnamed(cols []ast.Expression) string {
	names := make(map[string]struct{}, len(cols))
	for _, c := range cols {
		var name string
		switch x := c.(type) {
		case *ast.Identifier:
			if x.Name == "*" {
				continue
			}
			name = x.Name
		case *ast.AliasedExpression:
			name = x.Alias
		case *ast.StarExpression:
			continue
		default:
			return "select list has an unnamed expression"
		}
		k := strings.ToLower(name)
		if _, dup := names[k]; dup {
			return "select list repeats the column name " + name
		}
		names[k] = struct{}{}
	}
	return ""
}

// items returns list with the source's NULL placement made explicit for the
// target (see translateNullOrdering).
func (w *nullOrderWalk) items(list []ast.OrderByExpression, ctx *selectCtx) []ast.OrderByExpression {
	if len(list) == 0 || w.err != nil {
		return list
	}
	if w.from == dSQLite && w.to == dPostgres && ctx != nil {
		// Only a statement ORDER BY can name a select alias. For a set
		// operation ctx already points at its first projection.
		w.err = sqliteOrderAliases(list, ctx.cols)
	}
	if w.to != dSQLServer {
		return w.placeNulls(list, ctx)
	}
	// SQL Server rejects a repeated statement sort key (Msg 169), also spelled
	// differently (t.a and a, a position, an alias). A repeat sorts nothing
	// in any engine, so it is dropped from every ORDER BY: before the NULL
	// placement, so it gets no CASE key, and after it, where a CASE key the
	// query wrote may equal the one placeNulls added.
	return w.dropRepeatedKeys(w.placeNulls(w.dropRepeatedKeys(list, ctx), ctx), ctx)
}

// dropRepeatedKeys returns list without the items whose sort key repeats an
// earlier item's.
func (w *nullOrderWalk) dropRepeatedKeys(list []ast.OrderByExpression, ctx *selectCtx) []ast.OrderByExpression {
	if len(list) < 2 || w.err != nil {
		return list
	}
	var out []ast.OrderByExpression
	keys := make([]ast.Expression, 0, len(list))
	for i, it := range list {
		if it.Expression == nil || it.UsingOperator != "" || it.WithFill != nil {
			if out != nil {
				out = append(out, it)
			}
			continue
		}
		k := it.Expression
		if ctx != nil {
			if target, _, ok := resolveSelectItem(k, ctx.cols); ok {
				k = target
			}
		}
		repeat := false
		for _, prev := range keys {
			if w.sameSortKey(prev, k) {
				repeat = true
				break
			}
		}
		if repeat {
			if out == nil {
				out = make([]ast.OrderByExpression, 0, len(list)-1)
				out = append(out, list[:i]...)
			}
			continue
		}
		keys = append(keys, k)
		if out != nil {
			out = append(out, it)
		}
	}
	if out == nil {
		return list
	}
	return out
}

// sameSortKey reports whether the sort keys a and b are provably the same: one
// column (an unquoted name matched without case, except from ClickHouse, whose
// names are case-sensitive; a qualifier on one side only), a position, or the
// same expression.
func (w *nullOrderWalk) sameSortKey(a, b ast.Expression) bool {
	x, okA := a.(*ast.Identifier)
	y, okB := b.(*ast.Identifier)
	if okA && okB && x != nil && y != nil {
		quoted := x.Quoted || x.QuoteStyle != 0 || x.Quotes != 0 || y.Quoted || y.QuoteStyle != 0 || y.Quotes != 0
		sameName := x.Name == y.Name || (!quoted && w.from != dClickHouse && strings.EqualFold(x.Name, y.Name))
		return sameName && (x.Table == "" || y.Table == "" || strings.EqualFold(x.Table, y.Table))
	}
	if okA || okB {
		return false
	}
	t := exprText(a)
	return t != "" && t == exprText(b)
}

// placeNulls returns list with the source's NULL placement made explicit for
// the target.
func (w *nullOrderWalk) placeNulls(list []ast.OrderByExpression, ctx *selectCtx) []ast.OrderByExpression {
	if len(list) == 0 || w.err != nil {
		return list
	}
	var out []ast.OrderByExpression
	var sorted map[string]struct{} // result columns already sorted by a derived wrapper
	for i, it := range list {
		orig := it
		// Where the ORDER BY sees only result column names, a key that gets a
		// CASE key (and every key of a derived-table wrapper) is spelled as
		// the column name, so the key and its CASE key sort the same column.
		if ctx != nil && ctx.byName && (ctx.derived || w.needsKey(it, ctx)) {
			if it.Expression = w.resultColumn(it.Expression, ctx); w.err != nil {
				return list
			}
		}
		if ctx != nil && ctx.derived {
			// A later key on a column already sorted cannot change the order,
			// and SQL Server rejects the repeat (Msg 169) once t.a and a are
			// both spelled a: drop it.
			if name := derivedKeyName(it.Expression, ctx); name != "" {
				if _, dup := sorted[name]; dup {
					if out == nil {
						out = make([]ast.OrderByExpression, 0, len(list)+1)
						out = append(out, list[:i]...)
					}
					continue
				}
				if sorted == nil {
					sorted = map[string]struct{}{}
				}
				sorted[name] = struct{}{}
			}
		}
		repl, key := w.item(it, ctx)
		if w.err != nil {
			return list
		}
		if out == nil && key == nil && sameItem(repl, orig) && repl.Expression == orig.Expression {
			continue
		}
		if out == nil {
			out = make([]ast.OrderByExpression, 0, len(list)+1)
			out = append(out, list[:i]...)
		}
		if key != nil {
			out = append(out, ast.OrderByExpression{Expression: key, Ascending: true})
		}
		out = append(out, repl)
	}
	if out == nil {
		return list
	}
	return out
}

func sameItem(a, b ast.OrderByExpression) bool {
	if (a.NullsFirst == nil) != (b.NullsFirst == nil) {
		return false
	}
	return a.NullsFirst == nil || *a.NullsFirst == *b.NullsFirst
}

// item returns it with its NULL placement settled for the target and, for a
// target without NULLS FIRST/LAST whose default differs, the CASE sort key to
// put before it.
func (w *nullOrderWalk) item(it ast.OrderByExpression, ctx *selectCtx) (ast.OrderByExpression, ast.Expression) {
	if it.Expression == nil || it.UsingOperator != "" || it.WithFill != nil {
		return it, nil
	}
	if constantKey(it.Expression, ctx) {
		// The placement cannot matter; a target without the clause rejects it.
		if w.caseKey {
			it.NullsFirst = nil
		}
		return it, nil
	}
	explicit := it.NullsFirst != nil
	want, ok := w.wantFirst(it)
	if !ok {
		return it, nil
	}
	targetFirst, _ := defaultNullsFirst(w.to, it.Ascending)
	if !w.caseKey {
		if explicit || targetFirst == want {
			return it, nil
		}
		v := want
		it.NullsFirst = &v
		return it, nil
	}
	it.NullsFirst = nil
	if targetFirst == want {
		return it, nil
	}
	key := w.sortKey(it.Expression, ctx)
	if key == nil {
		return it, nil
	}
	nullRank, otherRank := "1", "0"
	if want {
		nullRank, otherRank = "0", "1"
	}
	return it, &ast.CaseExpression{
		WhenClauses: []ast.WhenClause{{
			Condition: &ast.BinaryExpression{Left: nullTestOperand(key), Operator: "IS NULL", Right: &ast.LiteralValue{Type: "null"}},
			Result:    &ast.LiteralValue{Value: nullRank, Type: "int"},
		}},
		ElseClause: &ast.LiteralValue{Value: otherRank, Type: "int"},
	}
}

// nullTestOperand returns key as the operand of the CASE key's IS NULL test,
// parenthesized when IS would otherwise bind to part of it. Every target binds
// IS tighter than NOT, AND, OR and XOR, and MySQL and MariaDB bind it tighter
// than BETWEEN, so ORDER BY a OR b, NOT a or a BETWEEN 1 AND 2 would test b,
// a or 2 for NULL (MySQL 8.4 and MariaDB 11: NOT NULL IS NULL is 0, (NOT
// NULL) IS NULL is 1). Arithmetic and concatenation bind tighter than IS
// everywhere and are left bare; every other operator and predicate is
// wrapped.
func nullTestOperand(key ast.Expression) ast.Expression {
	switch k := key.(type) {
	case *ast.BinaryExpression:
		if k == nil || (!k.Not && k.CustomOp == nil && !k.PipesOr && !k.Lambda) {
			switch k.Operator {
			case "+", "-", "*", "/", "%", "||":
				return key
			}
		}
	case *ast.UnaryExpression:
		if k == nil || k.Operator != ast.Not {
			return key
		}
	case *ast.BetweenExpression, *ast.InExpression, *ast.IsPredicateExpression,
		*ast.AnyAllExpression, *ast.AnyExpression, *ast.AllExpression,
		*ast.ExistsExpression, *ast.TernaryExpression, *ast.AssignmentExpression:
	default:
		return key
	}
	return &ast.ParenthesizedExpression{Expr: key}
}

// dropNullSortKeys removes ORDER BY NULL keys from the statement-level ORDER
// BY lists of stmt (a query's, or a set operation's), and an ORDER BY left
// empty. A NULL key sorts nothing in any engine; MySQL, MariaDB, SQLite,
// Oracle and ClickHouse accept it (MySQL's ORDER BY NULL suppresses the sort
// of a GROUP BY), PostgreSQL ("non-integer constant in ORDER BY") and SQL
// Server (Msg 408) reject it. Window and aggregate ORDER BY lists, where SQL
// Server requires a key, are left as written.
func dropNullSortKeys(stmt ast.Statement) {
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectStatement:
			if x != nil {
				x.OrderBy = withoutNullKeys(x.OrderBy)
			}
		case *ast.SetOperation:
			if x != nil && x.Tail != nil {
				x.Tail.OrderBy = withoutNullKeys(x.Tail.OrderBy)
			}
		}
		return true
	})
}

func withoutNullKeys(list []ast.OrderByExpression) []ast.OrderByExpression {
	var out []ast.OrderByExpression
	for i, it := range list {
		lit, ok := it.Expression.(*ast.LiteralValue)
		if ok && lit != nil && strings.EqualFold(lit.Type, "null") && it.UsingOperator == "" && it.WithFill == nil {
			if out == nil {
				out = make([]ast.OrderByExpression, 0, len(list)-1)
				out = append(out, list[:i]...)
			}
			continue
		}
		if out != nil {
			out = append(out, it)
		}
	}
	if out == nil {
		return list
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
