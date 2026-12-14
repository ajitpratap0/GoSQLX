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
	"strconv"
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/internal/reflplan"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Default NULL placement of an ORDER BY key without NULLS FIRST/LAST, checked
// on PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL Server (Azure SQL Edge),
// Oracle 23ai, ClickHouse 26 and SQLite 3.54 (#1050); Snowflake, Redshift and
// BigQuery from their documentation.
type nullDefault uint8

const (
	nullsUnknown    nullDefault = iota
	nullsLarge                  // NULL sorts as the largest value: ASC last, DESC first
	nullsSmall                  // NULL sorts as the smallest value: ASC first, DESC last
	nullsAlwaysLast             // NULL sorts last in both directions (ClickHouse)
)

func nullDefaultOf(d keywords.SQLDialect) nullDefault {
	switch d {
	case dPostgres, dOracle, dSnowflake, keywords.DialectRedshift:
		return nullsLarge
	case dMySQL, dMariaDB, dSQLServer, dSQLite, keywords.DialectBigQuery:
		return nullsSmall
	case dClickHouse:
		return nullsAlwaysLast
	}
	return nullsUnknown
}

// defaultNullsFirst reports whether NULLs come first for a key sorted in the
// given direction in d; ok is false when d's default is not known.
func defaultNullsFirst(d keywords.SQLDialect, asc bool) (first, ok bool) {
	switch nullDefaultOf(d) {
	case nullsLarge:
		return !asc, true
	case nullsSmall:
		return asc, true
	case nullsAlwaysLast:
		return false, true
	}
	return false, false
}

// hasNullsClause reports whether d accepts NULLS FIRST / NULLS LAST. MySQL,
// MariaDB and SQL Server reject it.
func hasNullsClause(d keywords.SQLDialect) bool {
	switch d {
	case dMySQL, dMariaDB, dSQLServer:
		return false
	}
	return true
}

// nullOrderingNeeded reports whether translateNullOrdering can change a
// statement for the pair: the defaults differ, or the target rejects the
// NULLS FIRST/LAST clause the source may have written.
func nullOrderingNeeded(from, to keywords.SQLDialect) bool {
	if from == to || nullDefaultOf(to) == nullsUnknown {
		return false
	}
	return !hasNullsClause(to) || nullDefaultOf(from) != nullDefaultOf(to)
}

// translateNullOrdering keeps the NULL placement of every ORDER BY key of stmt
// (statement, subquery, set operation, window, aggregate and WITHIN GROUP
// ORDER BY) when the source and target place NULLs differently by default.
// A key without NULLS FIRST/LAST gets the source's placement written out:
// NULLS FIRST/LAST where the target has the clause, otherwise a leading key
// CASE WHEN k IS NULL THEN 0|1 ELSE 1|0 END. An explicit NULLS FIRST/LAST is
// dropped for MySQL, MariaDB and SQL Server when it matches their default and
// becomes such a CASE key when it does not.
//
// Where the CASE key may not appear in the ORDER BY itself (a set operation or
// SELECT DISTINCT on SQL Server, which allows only select-list items there,
// and an expression key of a SELECT DISTINCT on MySQL, error 3065), the query
// becomes a derived table sorted by its column names:
// SELECT * FROM (<query>) ordered ORDER BY <CASE key>, <key>. A key that names
// no column of the result (a position of a * or of an unnamed expression) is
// refused. It returns the statement to use in place of stmt, which differs
// only when stmt itself is such a set operation.
//
// PostgreSQL: SELECT a FROM t ORDER BY a DESC
// MySQL:      SELECT a FROM t ORDER BY CASE WHEN a IS NULL THEN 0 ELSE 1 END, a DESC
// SQLite:     SELECT a FROM t ORDER BY a DESC NULLS FIRST
func translateNullOrdering(stmt ast.Statement, from, to keywords.SQLDialect) (ast.Statement, error) {
	if stmt == nil || !nullOrderingNeeded(from, to) {
		return stmt, nil
	}
	w := &nullOrderWalk{
		from: from, to: to, caseKey: !hasNullsClause(to),
		seen:     map[uintptr]struct{}{},
		setFirst: map[any]*ast.SelectStatement{},
		done:     map[*ast.SelectStatement]struct{}{},
	}
	if so, ok := stmt.(*ast.SetOperation); ok && so != nil {
		if wrapped := w.wrapSetIfNeeded(so); wrapped != nil {
			stmt = wrapped
		}
		if w.err != nil {
			return stmt, w.err
		}
	}
	v := reflect.ValueOf(stmt)
	w.walk(v, reflplan.Of(v.Type()))
	return stmt, w.err
}

type nullOrderWalk struct {
	from, to keywords.SQLDialect
	caseKey  bool
	seen     map[uintptr]struct{}
	// setFirst maps the SELECT (or QueryTail) holding the ORDER BY of a whole
	// set operation to the first SELECT of that operation, whose select list
	// names the result columns.
	setFirst map[any]*ast.SelectStatement
	// done holds the derived-table wrappers whose ORDER BY is already final.
	done map[*ast.SelectStatement]struct{}
	err  error
	// construct and hint replace the refusal text for a walk that does not
	// place NULLs (set_tails.go).
	construct, hint string
}

var (
	setOpType     = reflect.TypeFor[ast.SetOperation]()
	queryTailType = reflect.TypeFor[ast.QueryTail]()
	orderListType = reflect.TypeFor[[]ast.OrderByExpression]()
)

func (w *nullOrderWalk) walk(v reflect.Value, p *reflplan.Plan) {
	if w.err != nil {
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
			if wrapped := w.wrapSetIfNeeded(so); wrapped != nil {
				rv := reflect.ValueOf(wrapped)
				if !v.CanSet() || !rv.Type().AssignableTo(v.Type()) {
					w.refuse("on a set operation in this position")
					return
				}
				v.Set(rv)
				e = rv
			}
			if w.err != nil {
				return
			}
		}
		w.walk(e, reflplan.Of(e.Type()))
	case reflect.Struct:
		if v.CanAddr() {
			w.visit(v)
			if w.err != nil {
				return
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

func (w *nullOrderWalk) refuse(why string) {
	if w.err != nil {
		return
	}
	if w.construct != "" {
		w.err = &UnsupportedConstructError{Construct: w.construct + why, Target: w.to, Hint: w.hint}
		return
	}
	w.err = &UnsupportedConstructError{
		Construct: "default NULL ordering of ORDER BY " + why,
		Target:    w.to,
		Hint:      "add NULLS FIRST / NULLS LAST only where the target accepts it, or sort by a named column so the NULL placement can be written as a CASE key",
	}
}

// orderFields caches, per struct type, the indexes of its exported
// []OrderByExpression fields.
var orderFields sync.Map // reflect.Type -> []int

func orderFieldsOf(t reflect.Type) []int {
	if c, ok := orderFields.Load(t); ok {
		return c.([]int)
	}
	var idx []int
	for i := 0; i < t.NumField(); i++ {
		if f := t.Field(i); f.IsExported() && f.Type == orderListType {
			idx = append(idx, i)
		}
	}
	orderFields.Store(t, idx)
	return idx
}

// visit rewrites the ORDER BY lists held directly by the addressable struct
// v, before the walk descends into them.
func (w *nullOrderWalk) visit(v reflect.Value) {
	switch v.Type() {
	case setOpType:
		s := v.Addr().Interface().(*ast.SetOperation)
		first := firstSelect(s)
		if first == nil {
			return
		}
		// The outermost set operation is visited first and claims the ORDER BY
		// for its own first SELECT.
		if s.Tail != nil {
			if _, ok := w.setFirst[s.Tail]; !ok {
				w.setFirst[s.Tail] = first
			}
		}
		if last := lastSelect(s); last != nil {
			if _, done := w.setFirst[last]; !done {
				w.setFirst[last] = first
			}
		}
		return
	case selectType:
		s := v.Addr().Interface().(*ast.SelectStatement)
		if _, ok := w.done[s]; ok {
			return
		}
		if first, ok := w.setFirst[s]; ok {
			s.OrderBy = w.items(s.OrderBy, &selectCtx{cols: first.Columns, byName: true})
			return
		}
		// DISTINCT ON is not a restriction here: the targets that need a CASE
		// key (MySQL, MariaDB, SQL Server) lack DISTINCT ON, which a later rule
		// refuses.
		ctx := &selectCtx{cols: s.Columns, distinct: s.Distinct && len(s.DistinctOnColumns) == 0}
		if ctx.distinct && w.distinctNeedsWrap(s.OrderBy, ctx) {
			w.wrapSelect(s)
			return
		}
		s.OrderBy = w.items(s.OrderBy, ctx)
		return
	case queryTailType:
		t := v.Addr().Interface().(*ast.QueryTail)
		if first, ok := w.setFirst[t]; ok {
			t.OrderBy = w.items(t.OrderBy, &selectCtx{cols: first.Columns, byName: true})
		}
		return
	case tableRefType:
		tr := v.Addr().Interface().(*ast.TableReference)
		if tr.SetSubquery != nil {
			if wrapped := w.wrapSetIfNeeded(tr.SetSubquery); wrapped != nil {
				tr.Subquery, tr.SetSubquery = wrapped, nil
			}
		}
		return
	case funcCallType:
		f := v.Addr().Interface().(*ast.FunctionCall)
		f.OrderBy = w.items(f.OrderBy, nil)
		if !nullsIgnoredWithinGroup(f.Name) && (!w.caseKey || stringAggregate(f.Name)) {
			f.WithinGroup = w.items(f.WithinGroup, nil)
		}
		return
	}
	// WindowSpec, DELETE / UPDATE ORDER BY, MATCH_RECOGNIZE, KEEP, PIVOT ...
	for _, i := range orderFieldsOf(v.Type()) {
		fv := v.Field(i)
		list := fv.Interface().([]ast.OrderByExpression)
		if len(list) > 0 {
			fv.Set(reflect.ValueOf(w.items(list, nil)))
		}
	}
}

// nullsIgnoredWithinGroup lists the ordered-set aggregates that skip NULL
// inputs, so the NULL placement of their sort key cannot change the result.
func nullsIgnoredWithinGroup(name string) bool {
	switch strings.ToUpper(name) {
	case "PERCENTILE_CONT", "PERCENTILE_DISC", "MEDIAN", "MODE":
		return true
	}
	return false
}

// stringAggregate reports whether name is an ordered string aggregate whose
// WITHIN GROUP accepts more than one sort key, so a CASE key can lead it.
func stringAggregate(name string) bool {
	switch strings.ToUpper(name) {
	case "STRING_AGG", "LISTAGG", "GROUP_CONCAT":
		return true
	}
	return false
}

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

// constantKey reports whether e is a sort key whose NULL placement cannot
// matter: NULL (ORDER BY NULL sorts nothing), any other literal in a window or
// aggregate ORDER BY, a non-integer literal in a statement ORDER BY (an
// integer there is a column position), and a call without arguments that
// never returns NULL (RANDOM(), NOW(), NEWID(), ...).
func constantKey(e ast.Expression, ctx *selectCtx) bool {
	switch x := e.(type) {
	case *ast.LiteralValue:
		if x == nil {
			return false
		}
		return strings.EqualFold(x.Type, "null") || ctx == nil || !strings.EqualFold(x.Type, "int")
	case *ast.FunctionCall:
		return x != nil && len(x.Arguments) == 0 && x.Over == nil && x.Filter == nil && nonNullCalls[strings.ToUpper(x.Name)]
	}
	return false
}

// nonNullCalls never return NULL when called without arguments.
var nonNullCalls = map[string]bool{
	"RANDOM": true, "RAND": true, "NEWID": true, "UUID": true, "GEN_RANDOM_UUID": true, "GENERATEUUIDV4": true,
	"NOW": true, "CURRENT_TIMESTAMP": true, "GETDATE": true, "SYSDATE": true, "SYSTIMESTAMP": true,
	"SYSDATETIME": true, "LOCALTIMESTAMP": true, "TODAY": true,
}

// sortKey returns the expression the CASE key tests for NULL: e itself for a
// window or aggregate key, the select-list expression a position or alias
// names in a statement ORDER BY, or the result column name where the ORDER BY
// sees only those (a set operation or a derived-table wrapper). It refuses a
// key it cannot resolve.
func (w *nullOrderWalk) sortKey(e ast.Expression, ctx *selectCtx) ast.Expression {
	if ctx == nil {
		return cloneExpr(e)
	}
	target, alias, resolved := resolveSelectItem(e, ctx.cols)
	if lit, ok := e.(*ast.LiteralValue); ok && lit != nil && !resolved {
		w.refuse("position " + literalText(lit) + ", which names no single select-list expression")
		return nil
	}
	if ctx.byName {
		switch {
		case alias != nil:
			return &ast.Identifier{Name: alias.Alias, Quotes: alias.AliasQuote}
		case resolved:
			if id, ok := target.(*ast.Identifier); ok && id != nil {
				return columnName(id)
			}
			w.refuse("position naming an unnamed result column")
			return nil
		}
		if id, ok := e.(*ast.Identifier); ok && id != nil {
			return columnName(id)
		}
		w.refuse("expression that is not a result column name")
		return nil
	}
	if !resolved {
		target = e
	}
	return cloneExpr(target)
}

// resultColumn returns the ORDER BY key e of a query sorted by its result
// column names (a set operation, or the derived table a query is wrapped in)
// as the name of the column it sorts: the alias it names, or the name of the
// select-list item it repeats (t.a for a select item t.a or a, an expression
// for the same expression AS name). In a derived-table wrapper a position is
// spelled as the name of the column it numbers too; elsewhere, and over *, it
// is kept. It refuses a key that names no column.
//
//	SELECT DISTINCT t.a AS x FROM t ORDER BY t.a, 1
//	SELECT * FROM (SELECT DISTINCT t.a AS x FROM t) ordered ORDER BY ..., x
func (w *nullOrderWalk) resultColumn(e ast.Expression, ctx *selectCtx) ast.Expression {
	if lit, ok := e.(*ast.LiteralValue); ok && lit != nil {
		if ctx.derived {
			if target, alias, ok := resolveSelectItem(lit, ctx.cols); ok {
				if alias != nil {
					return &ast.Identifier{Name: alias.Alias, Quotes: alias.AliasQuote}
				}
				if id, isID := target.(*ast.Identifier); isID && id != nil {
					return columnName(id)
				}
			}
		}
		return e // a position over * or an unnamed column, or a constant
	}
	id, _ := e.(*ast.Identifier)
	if id != nil && id.Table == "" {
		for _, c := range ctx.cols {
			if a, ok := c.(*ast.AliasedExpression); ok && a != nil && strings.EqualFold(a.Alias, id.Name) {
				return &ast.Identifier{Name: a.Alias, Quotes: a.AliasQuote}
			}
		}
	}
	star := false
	for _, c := range ctx.cols {
		if isStarItem(c) {
			star = true
			continue
		}
		expr, alias, ok := unalias(c)
		if !ok || !sameColumnRef(e, expr) {
			continue
		}
		if alias != nil {
			return &ast.Identifier{Name: alias.Alias, Quotes: alias.AliasQuote}
		}
		if cid, ok := expr.(*ast.Identifier); ok && cid != nil {
			return columnName(cid)
		}
	}
	if id != nil && star {
		// The column comes through a * of the select list under its own name.
		return columnName(id)
	}
	w.refuse("key " + exprText(e) + ", which names no result column the sorted derived table or set operation has")
	return nil
}

// derivedKeyName returns the lower-case result column name a key of a
// derived-table wrapper sorts (a name, or a position of a named item), or "".
func derivedKeyName(e ast.Expression, ctx *selectCtx) string {
	switch x := e.(type) {
	case *ast.Identifier:
		if x != nil && x.Table == "" {
			return strings.ToLower(x.Name)
		}
	case *ast.LiteralValue:
		target, alias, ok := resolveSelectItem(x, ctx.cols)
		if !ok {
			return ""
		}
		if alias != nil {
			return strings.ToLower(alias.Alias)
		}
		if id, isID := target.(*ast.Identifier); isID && id != nil {
			return strings.ToLower(id.Name)
		}
	}
	return ""
}

// sameColumnRef reports whether the ORDER BY key e repeats the select-list
// item c: the same column (a qualifier on only one side, or the same one on
// both), or the same expression.
func sameColumnRef(e, c ast.Expression) bool {
	if a, ok := e.(*ast.Identifier); ok && a != nil {
		b, ok := c.(*ast.Identifier)
		return ok && b != nil && strings.EqualFold(a.Name, b.Name) &&
			(a.Table == "" || b.Table == "" || strings.EqualFold(a.Table, b.Table))
	}
	t := exprText(e)
	return t != "" && t == exprText(c)
}

func exprText(e ast.Expression) string {
	if s, ok := e.(interface{ SQL() string }); ok && s != nil {
		return s.SQL()
	}
	return ""
}

// columnName returns the unqualified name of the column id, keeping the
// delimiters its name part needs.
func columnName(id *ast.Identifier) *ast.Identifier {
	out := &ast.Identifier{Name: id.Name, Quoted: id.Quoted, QuoteStyle: id.QuoteStyle}
	if id.Quotes.Part(0) {
		out.Quotes = ast.QuotedName(id.Quotes.Style())
	} else if id.Quotes.HasStyle() {
		out.Quotes = ast.NameQuoteOf(id.Quotes.Style())
	}
	return out
}

func isBareColumn(e ast.Expression) bool {
	id, ok := e.(*ast.Identifier)
	return ok && id != nil
}

func literalText(l *ast.LiteralValue) string {
	if s, ok := l.Value.(string); ok {
		return s
	}
	return ""
}

// resolveSelectItem returns the select-list expression a statement ORDER BY
// key names: the n-th item for the integer n, or the aliased item for a bare
// name equal to an alias (a select alias takes precedence over a column of
// the same name in every engine here). alias is the item's alias, if any.
func resolveSelectItem(e ast.Expression, cols []ast.Expression) (ast.Expression, *ast.AliasedExpression, bool) {
	switch x := e.(type) {
	case *ast.LiteralValue:
		if x == nil || !strings.EqualFold(x.Type, "int") {
			return nil, nil, false
		}
		n, err := strconv.Atoi(literalText(x))
		if err != nil || n < 1 || n > len(cols) {
			return nil, nil, false
		}
		for _, c := range cols[:n] {
			if isStarItem(c) {
				return nil, nil, false
			}
		}
		return unalias(cols[n-1])
	case *ast.Identifier:
		if x == nil || x.Table != "" {
			return nil, nil, false
		}
		for _, c := range cols {
			if a, ok := c.(*ast.AliasedExpression); ok && a != nil && strings.EqualFold(a.Alias, x.Name) {
				return a.Expr, a, a.Expr != nil
			}
		}
	}
	return nil, nil, false
}

func unalias(e ast.Expression) (ast.Expression, *ast.AliasedExpression, bool) {
	if a, ok := e.(*ast.AliasedExpression); ok && a != nil {
		return a.Expr, a, a.Expr != nil
	}
	return e, nil, e != nil
}

func isStarItem(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.Identifier:
		return x != nil && x.Name == "*"
	case *ast.StarExpression:
		return x != nil
	case *ast.AliasedExpression:
		return x != nil && isStarItem(x.Expr)
	}
	return false
}

// cloneExpr returns an independent deep copy of e. The copy shares no node
// with e, so rewrite rules and pool release treat the two separately.
func cloneExpr(e ast.Expression) ast.Expression {
	if e == nil {
		return nil
	}
	c := cloneValue(reflect.ValueOf(e), map[uintptr]reflect.Value{})
	out, _ := c.Interface().(ast.Expression)
	return out
}

func cloneValue(v reflect.Value, memo map[uintptr]reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		if c, ok := memo[v.Pointer()]; ok {
			return c
		}
		c := reflect.New(v.Type().Elem())
		memo[v.Pointer()] = c
		c.Elem().Set(cloneValue(v.Elem(), memo))
		return c
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(cloneValue(v.Elem(), memo))
		return out
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		for i := 0; i < v.NumField(); i++ {
			if f := out.Field(i); f.CanSet() {
				f.Set(cloneValue(v.Field(i), memo))
			}
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(cloneValue(v.Index(i), memo))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(cloneValue(v.Index(i), memo))
		}
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		it := v.MapRange()
		for it.Next() {
			out.SetMapIndex(it.Key(), cloneValue(it.Value(), memo))
		}
		return out
	}
	return v
}
