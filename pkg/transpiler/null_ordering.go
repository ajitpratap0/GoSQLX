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
	alignKey bool // the CASE key sorts in the direction of the key after it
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
	setOpType      = reflect.TypeFor[ast.SetOperation]()
	queryTailType  = reflect.TypeFor[ast.QueryTail]()
	windowSpecType = reflect.TypeFor[ast.WindowSpec]()
	orderListType  = reflect.TypeFor[[]ast.OrderByExpression]()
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
		ctx := &selectCtx{cols: s.Columns, distinct: s.Distinct && len(s.DistinctOnColumns) == 0, grouped: len(s.GroupBy) > 0}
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
		if w.caseKey && f.Over != nil && offsetRange(f.Over.FrameClause) && ignoresFrame(f.Name) {
			// The frame has no effect here, and without it the window takes
			// the CASE key.
			f.Over.FrameClause = nil
		}
		// MySQL sorts GROUP_CONCAT by the direction of a constant key instead
		// of the direction of the key after it, and k IS NULL is constant for a
		// NOT NULL column. Give the CASE key the direction of its own key.
		w.alignKey = w.to == dMySQL && f.Over == nil
		f.OrderBy = w.items(f.OrderBy, nil)
		if !nullsIgnoredWithinGroup(f.Name) && (!w.caseKey || stringAggregate(f.Name)) {
			f.WithinGroup = w.items(f.WithinGroup, nil)
		}
		w.alignKey = false
		return
	case windowSpecType:
		if s := v.Addr().Interface().(*ast.WindowSpec); w.caseKey && offsetRange(s.FrameClause) {
			w.offsetRangeKeys(s)
			return
		}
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

// offsetRange reports whether f is RANGE with a value PRECEDING or FOLLOWING,
// which every engine reads with a single sort key only.
func offsetRange(f *ast.WindowFrame) bool {
	return f != nil && strings.EqualFold(f.Type, "RANGE") && (f.Start.Value != nil || f.End != nil && f.End.Value != nil)
}

// ignoresFrame reports whether the window function name numbers or reads rows
// by their position in the partition, whatever the frame is. FIRST_VALUE,
// LAST_VALUE, NTH_VALUE and the aggregates read the frame: listing one here
// would drop a frame that changes its result.
func ignoresFrame(name string) bool {
	switch strings.ToUpper(name) {
	case "ROW_NUMBER", "RANK", "DENSE_RANK", "PERCENT_RANK", "CUME_DIST", "NTILE", "LAG", "LEAD":
		return true
	}
	return false
}

// offsetRangeKeys settles the sort key of a window with a RANGE offset, where
// a CASE key cannot lead it. With no UNBOUNDED end such a frame holds the rows
// within the offset, or the other NULL rows for a NULL key, so the place of
// the NULLs does not matter and the key keeps the target's own. An UNBOUNDED
// end reaches over the NULLs, and a named window may serve a function that
// ignores the frame: both are refused when a CASE key would be needed.
func (w *nullOrderWalk) offsetRangeKeys(s *ast.WindowSpec) {
	keys := w.items(s.OrderBy, nil)
	if w.err != nil || len(keys) == len(s.OrderBy) {
		s.OrderBy = keys
		return
	}
	unbounded := func(b *ast.WindowFrameBound) bool {
		return b != nil && strings.HasPrefix(strings.ToUpper(b.Type), "UNBOUNDED")
	}
	if s.Name != "" || s.BaseWindow != "" || unbounded(&s.FrameClause.Start) || unbounded(s.FrameClause.End) {
		w.refuse("in a window with a RANGE offset")
		return
	}
	for i := range s.OrderBy {
		s.OrderBy[i].NullsFirst = nil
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
