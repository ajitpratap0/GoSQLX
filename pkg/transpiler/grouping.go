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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Grouping forms (#1042). Every GoSQLX parser reads the trailing GROUP BY
// modifiers (WITH ROLLUP, WITH CUBE, WITH TOTALS) and the standard ROLLUP(),
// CUBE(), GROUPING SETS and GROUPING(), so the target re-parse does not stop
// a form the target engine rejects. groupingTargets lists, per target, what
// the engine runs; checkGrouping rewrites between the two spellings where
// they mean the same and refuses the rest.
//
// The PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL Server, Oracle 23ai,
// ClickHouse and SQLite 3.54 rows were checked on live engines, each refused
// form rejected and each kept form run. Snowflake, BigQuery and Redshift come
// from their documentation; a Snowflake form the documentation does not
// settle keeps the earlier pass-through.

// groupingMix says which GROUP BY lists may hold ROLLUP(), CUBE() or
// GROUPING SETS next to another key.
type groupingMix uint8

const (
	mixAny      groupingMix = iota // any mix of plain keys and grouping forms
	mixNone                        // a grouping form is the whole GROUP BY
	mixTrailing                    // plain keys, then one ROLLUP() or CUBE() (Redshift partial ROLLUP / CUBE)
)

// groupingFunc says where GROUPING() runs.
type groupingFunc uint8

const (
	groupingAny        groupingFunc = iota // with any GROUP BY
	groupingWithRollup                     // only in a SELECT with ROLLUP (MySQL: error 1111 otherwise)
	groupingNone                           // no GROUPING() function
)

// groupingSupport is one target's row of the grouping support table.
type groupingSupport struct {
	withRollup, withCube, withTotals bool // trailing modifiers run as written
	// rewriteWith: WITH ROLLUP / WITH CUBE over a plain key list is written
	// as ROLLUP(...) / CUBE(...).
	rewriteWith bool
	// rollupToWith: a GROUP BY that is one ROLLUP(...) over single values is
	// written as WITH ROLLUP (MariaDB has no ROLLUP()).
	rollupToWith       bool
	rollup, cube, sets bool // GROUP BY ROLLUP(...), CUBE(...), GROUPING SETS (...)
	mix                groupingMix
	nestedRollup       bool // ROLLUP() / CUBE() as an element of GROUPING SETS
	nestedSets         bool // GROUPING SETS as an element of GROUPING SETS
	rowItems           bool // a row value (a, b) as an element of ROLLUP() / CUBE()
	rollupOrderBy      bool // ROLLUP with ORDER BY in the same SELECT
	grouping           groupingFunc
	positions          bool // an integer GROUP BY key is a select-list position
	extConstants       bool // ... also inside ROLLUP(), CUBE() and GROUPING SETS
}

var groupingTargets = map[keywords.SQLDialect]groupingSupport{
	dPostgres: {rewriteWith: true, rollup: true, cube: true, sets: true, mix: mixAny,
		nestedRollup: true, nestedSets: true, rowItems: true, rollupOrderBy: true,
		positions: true, extConstants: true},
	// MySQL 8.4: CUBE() needs the HeatWave secondary engine (error 3889);
	// ROLLUP() is the whole GROUP BY, over single values (error 1241 for a
	// row value).
	dMySQL: {withRollup: true, rollup: true, mix: mixNone, rollupOrderBy: true,
		grouping: groupingWithRollup, positions: true, extConstants: true},
	// MariaDB 11: no ROLLUP() / CUBE() functions (error 1630), no GROUPING
	// SETS, WITH CUBE "not yet supported" (1235), WITH ROLLUP refused with
	// ORDER BY (1221), no GROUPING() (1305).
	dMariaDB: {withRollup: true, rollupToWith: true, mix: mixNone, grouping: groupingNone,
		positions: true, extConstants: true},
	dSQLite: {mix: mixNone, rollupOrderBy: true, grouping: groupingNone, positions: true, extConstants: true},
	// SQL Server and Oracle (group_by_position_enabled FALSE, the default)
	// read an integer GROUP BY key as a constant: error 164 and ORA-03162.
	dSQLServer: {withRollup: true, withCube: true, rollup: true, cube: true, sets: true, mix: mixAny,
		nestedRollup: true, rowItems: true, rollupOrderBy: true},
	dOracle: {rewriteWith: true, rollup: true, cube: true, sets: true, mix: mixAny,
		nestedRollup: true, rowItems: true, rollupOrderBy: true},
	dSnowflake: {rewriteWith: true, rollup: true, cube: true, sets: true, mix: mixAny,
		nestedRollup: true, nestedSets: true, rowItems: true, rollupOrderBy: true,
		positions: true, extConstants: true},
	// ClickHouse: each grouping form only as the whole GROUP BY (Code 62),
	// and none inside GROUPING SETS.
	dClickHouse: {withRollup: true, withCube: true, withTotals: true, rollup: true, cube: true, sets: true,
		mix: mixNone, rowItems: true, rollupOrderBy: true, positions: true, extConstants: true},
	// BigQuery: GROUP BY is plain items, ALL, GROUPING SETS, ROLLUP, CUBE
	// or (); GROUPING SETS may hold ROLLUP and CUBE; column ordinals are
	// groupable items.
	keywords.DialectBigQuery: {rewriteWith: true, rollup: true, cube: true, sets: true, mix: mixNone,
		nestedRollup: true, rowItems: true, rollupOrderBy: true, positions: true, extConstants: true},
	// Redshift: GROUP BY expr, ..., ROLLUP|CUBE(...) (partial ROLLUP and
	// CUBE), nested grouping inside GROUPING SETS, and no constant as a
	// grouping column of an aggregation extension.
	keywords.DialectRedshift: {rewriteWith: true, rollup: true, cube: true, sets: true, mix: mixTrailing,
		nestedRollup: true, nestedSets: true, rowItems: true, rollupOrderBy: true, positions: true},
}

// groupingKnown reports whether the grouping forms are checked for d. This
// includes BigQuery and Redshift, which have no other support table.
func groupingKnown(d keywords.SQLDialect) bool {
	_, ok := groupingTargets[d]
	return ok
}

const (
	// groupingLevelsHint is the manual equivalent of a grouping form the
	// target cannot run.
	groupingLevelsHint = "combine one GROUP BY query per grouping level with UNION ALL"
	positionHint       = "write the select-list expression instead of its position"
)

// checkGrouping applies the grouping support table to one SELECT: first the
// rewrites, then the refusals. It reports at most one refusal per SELECT.
func (w *hazardWalk) checkGrouping(s *ast.SelectStatement, pos models.Location) {
	g, ok := groupingTargets[w.to]
	if !ok {
		return
	}
	rewriteGroupingModifiers(s, g)
	e := groupingRefusal(s, g)
	if e == nil {
		return
	}
	e.Target = w.to
	if e.manual {
		e.Reason = fmt.Sprintf("%s is not supported in %s and is not translated automatically", e.Construct, w.to)
	}
	// The refusal is placed at the first located node of its clause (the
	// GROUPING() call, else the GROUP BY keys), which follows the select
	// list. Without one (GROUP BY 1) it is reported only when nothing else
	// in the statement is refused, so a refused construct earlier in the
	// same SELECT is still named first.
	if e.Pos.Line == 0 {
		e.Pos = firstLocated(s.GroupBy)
	}
	if e.Pos.Line > 0 {
		w.found = append(w.found, &e.UnsupportedConstructError)
		return
	}
	e.Pos = pos
	w.late = append(w.late, &e.UnsupportedConstructError)
}

// firstLocated returns the earliest source position held by an identifier
// or function call in list, or the zero Location.
func firstLocated(list []ast.Expression) models.Location {
	var best models.Location
	for _, k := range list {
		if k == nil {
			continue
		}
		ast.Inspect(k, func(n ast.Node) bool {
			var p models.Location
			switch n := n.(type) {
			case *ast.SelectStatement, *ast.SetOperation:
				return false
			case *ast.Identifier:
				if n != nil {
					p = n.Pos
				}
			case *ast.FunctionCall:
				if n != nil {
					p = n.Pos
				}
			}
			if p.Line > 0 && (best.Line == 0 || before(p, best)) {
				best = p
			}
			return true
		})
	}
	return best
}

// groupingError is a refusal before its target and position are known.
type groupingError struct {
	UnsupportedConstructError
	manual bool
}

func refuseGrouping(construct, hint string, manual bool) *groupingError {
	return &groupingError{UnsupportedConstructError{Construct: construct, Hint: hint}, manual}
}

// rewriteGroupingModifiers translates between the trailing GROUP BY
// modifiers and the standard grouping functions where they mean the same.
// WITH ROLLUP covers the whole GROUP BY list, so GROUP BY a, b WITH ROLLUP is
// GROUP BY ROLLUP(a, b), and WITH CUBE is CUBE(a, b): the same rows, NULL
// subtotal rows included, on every engine that has both forms.
//   - rewriteWith targets reject the WITH form: it becomes ROLLUP(...) /
//     CUBE(...).
//   - rollupToWith (MariaDB) has no ROLLUP(): a GROUP BY that is one
//     ROLLUP(...) over single values becomes WITH ROLLUP.
//
// Anything else (GROUP BY ALL, a list that holds grouping forms or row
// values, WITH TOTALS) is left for groupingRefusal.
func rewriteGroupingModifiers(s *ast.SelectStatement, g groupingSupport) {
	if x := s.Extras; x != nil && (x.GroupByModifiers.WithRollup || x.GroupByModifiers.WithCube) {
		m := &x.GroupByModifiers
		if !g.rewriteWith || m.All || !plainGroupingList(s.GroupBy) {
			return
		}
		var e ast.Expression
		if m.WithRollup {
			e = &ast.RollupExpression{Expressions: s.GroupBy}
		} else {
			e = &ast.CubeExpression{Expressions: s.GroupBy}
		}
		s.GroupBy = []ast.Expression{e}
		m.WithRollup, m.WithCube = false, false
		return
	}
	// With ORDER BY the WITH ROLLUP form is refused as well (MariaDB error
	// 1221), so the ROLLUP() stays for the refusal to name.
	if !g.rollupToWith || len(s.GroupBy) != 1 || len(s.OrderBy) > 0 {
		return
	}
	r, ok := s.GroupBy[0].(*ast.RollupExpression)
	if !ok || r == nil || !plainGroupingList(r.Expressions) {
		return
	}
	if x := s.Extras; x != nil && (!x.GroupByModifiers.IsZero() || x.GroupByModifiers.Distinct) {
		return
	}
	s.GroupBy = r.Expressions
	s.EnsureExtras().GroupByModifiers.WithRollup = true
}

// plainGroupingList reports whether list is non-empty and holds only plain
// grouping expressions: no ROLLUP / CUBE / GROUPING SETS and no row value,
// whose meaning inside ROLLUP() (one composite column) differs from a
// trailing WITH ROLLUP.
func plainGroupingList(list []ast.Expression) bool {
	if len(list) == 0 {
		return false
	}
	for _, e := range list {
		switch e.(type) {
		case nil, *ast.RollupExpression, *ast.CubeExpression, *ast.GroupingSetsExpression, *ast.TupleExpression:
			return false
		}
	}
	return true
}

// groupingRefusal returns the first grouping form of s that target row g
// cannot run, or nil.
func groupingRefusal(s *ast.SelectStatement, g groupingSupport) *groupingError {
	var m ast.GroupByModifiers
	if s.Extras != nil {
		m = s.Extras.GroupByModifiers
	}
	if e := modifierRefusal(m, g); e != nil {
		return e
	}
	hasRollup := m.WithRollup || m.WithCube
	for _, k := range s.GroupBy {
		switch k.(type) {
		case *ast.RollupExpression, *ast.CubeExpression:
			hasRollup = true
		}
	}
	if hasRollup && len(s.OrderBy) > 0 && !g.rollupOrderBy {
		name := "GROUP BY ROLLUP(...) with ORDER BY"
		if m.WithRollup || m.WithCube {
			name = "GROUP BY ... WITH ROLLUP with ORDER BY"
		}
		return refuseGrouping(name, "sort in an enclosing SELECT: SELECT * FROM (...) AS s ORDER BY ...", true)
	}
	if e := groupingListRefusal(s.GroupBy, g); e != nil {
		return e
	}
	if call := groupingCall(s); call != nil {
		var e *groupingError
		switch {
		case g.grouping == groupingNone:
			e = refuseGrouping("GROUPING()", "", false)
		case g.grouping == groupingWithRollup && !hasRollup:
			e = refuseGrouping("GROUPING() without ROLLUP", "it is 0 on every row of a GROUP BY without ROLLUP", true)
		}
		if e != nil {
			e.Pos = call.Pos
		}
		return e
	}
	return nil
}

// modifierRefusal refuses a trailing GROUP BY modifier that is still in
// place after rewriteGroupingModifiers.
func modifierRefusal(m ast.GroupByModifiers, g groupingSupport) *groupingError {
	switch {
	case m.WithRollup && !g.withRollup:
		hint := groupingLevelsHint
		if g.rollup {
			hint = "list the grouping keys in GROUP BY ROLLUP(...)"
		}
		return refuseGrouping("GROUP BY ... WITH ROLLUP", hint, true)
	case m.WithCube && !g.withCube:
		hint := groupingLevelsHint
		if g.cube {
			hint = "list the grouping keys in GROUP BY CUBE(...)"
		}
		return refuseGrouping("GROUP BY ... WITH CUBE", hint, true)
	case m.WithTotals && !g.withTotals:
		return refuseGrouping("ClickHouse GROUP BY ... WITH TOTALS", "", false)
	}
	return nil
}

// groupingListRefusal checks the GROUP BY keys: the grouping forms the
// target has, how they combine, what they hold, and positional keys.
func groupingListRefusal(list []ast.Expression, g groupingSupport) *groupingError {
	exts := 0
	for _, k := range list {
		switch k.(type) {
		case *ast.RollupExpression:
			if !g.rollup {
				return refuseGrouping("GROUP BY ROLLUP(...)", groupingLevelsHint, true)
			}
		case *ast.CubeExpression:
			if !g.cube {
				return refuseGrouping("GROUP BY CUBE(...)", groupingLevelsHint, true)
			}
		case *ast.GroupingSetsExpression:
			if !g.sets {
				return refuseGrouping("GROUP BY GROUPING SETS (...)", groupingLevelsHint, true)
			}
		default:
			continue
		}
		exts++
	}
	if exts > 0 && len(list) > 1 && !mixAllowed(list, exts, g.mix) {
		return refuseGrouping("ROLLUP, CUBE or GROUPING SETS combined with other GROUP BY keys", groupingLevelsHint, true)
	}
	for _, k := range list {
		var e *groupingError
		switch k := k.(type) {
		case *ast.RollupExpression:
			e = groupingItemsRefusal(k.Expressions, g)
		case *ast.CubeExpression:
			e = groupingItemsRefusal(k.Expressions, g)
		case *ast.GroupingSetsExpression:
			e = groupingSetsRefusal(k, g)
		default:
			e = positionRefusal(k, g, false)
		}
		if e != nil {
			return e
		}
	}
	return nil
}

// mixAllowed reports whether a GROUP BY list of several keys, exts of them
// grouping forms, is one the target runs.
func mixAllowed(list []ast.Expression, exts int, mix groupingMix) bool {
	switch mix {
	case mixAny:
		return true
	case mixTrailing:
		if exts != 1 {
			return false
		}
		switch list[len(list)-1].(type) {
		case *ast.RollupExpression, *ast.CubeExpression:
			return true
		}
	}
	return false
}

// groupingItemsRefusal checks the elements of a ROLLUP() or CUBE().
func groupingItemsRefusal(items []ast.Expression, g groupingSupport) *groupingError {
	for _, it := range items {
		if t, ok := it.(*ast.TupleExpression); ok && t != nil {
			if !g.rowItems {
				return refuseGrouping("a row value inside ROLLUP(...) or CUBE(...)", groupingLevelsHint, true)
			}
			for _, x := range t.Expressions {
				if e := positionRefusal(x, g, true); e != nil {
					return e
				}
			}
			continue
		}
		if e := positionRefusal(it, g, true); e != nil {
			return e
		}
	}
	return nil
}

// groupingSetsRefusal checks the sets of a GROUPING SETS.
func groupingSetsRefusal(gs *ast.GroupingSetsExpression, g groupingSupport) *groupingError {
	if gs == nil {
		return nil
	}
	for _, set := range gs.Sets {
		for _, it := range set {
			var e *groupingError
			switch it := it.(type) {
			case *ast.RollupExpression:
				e = nestedRefusal(g.nestedRollup)
				if e == nil {
					e = groupingItemsRefusal(it.Expressions, g)
				}
			case *ast.CubeExpression:
				e = nestedRefusal(g.nestedRollup)
				if e == nil {
					e = groupingItemsRefusal(it.Expressions, g)
				}
			case *ast.GroupingSetsExpression:
				e = nestedRefusal(g.nestedSets)
				if e == nil {
					e = groupingSetsRefusal(it, g)
				}
			default:
				e = positionRefusal(it, g, true)
			}
			if e != nil {
				return e
			}
		}
	}
	return nil
}

func nestedRefusal(ok bool) *groupingError {
	if ok {
		return nil
	}
	return refuseGrouping("ROLLUP, CUBE or GROUPING SETS inside GROUPING SETS",
		"list the grouping sets they stand for", true)
}

// positionRefusal refuses an integer GROUP BY key where the target does not
// read it as a select-list position (inExt: inside a grouping form).
func positionRefusal(k ast.Expression, g groupingSupport, inExt bool) *groupingError {
	l, ok := k.(*ast.LiteralValue)
	if !ok || l == nil || l.Type != "int" {
		return nil
	}
	switch {
	case !g.positions:
		return refuseGrouping("GROUP BY position", positionHint, true)
	case inExt && !g.extConstants:
		return refuseGrouping("GROUP BY position inside ROLLUP, CUBE or GROUPING SETS", positionHint, true)
	}
	return nil
}

// groupingCall returns the first GROUPING() call in the select list,
// HAVING, QUALIFY or ORDER BY of s, or nil; a subquery's calls belong to its
// own SELECT and are checked there.
func groupingCall(s *ast.SelectStatement) *ast.FunctionCall {
	var found *ast.FunctionCall
	visit := func(n ast.Node) bool {
		if found != nil {
			return false
		}
		switch n := n.(type) {
		case *ast.SelectStatement, *ast.SetOperation:
			return false
		case *ast.FunctionCall:
			if n != nil && strings.EqualFold(n.Name, "GROUPING") {
				found = n
				return false
			}
		}
		return true
	}
	inspect := func(e ast.Expression) {
		if e != nil && found == nil {
			ast.Inspect(e, visit)
		}
	}
	for _, c := range s.Columns {
		inspect(c)
	}
	inspect(s.Having)
	inspect(s.Qualify)
	for i := range s.OrderBy {
		inspect(s.OrderBy[i].Expression)
	}
	return found
}
