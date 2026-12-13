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
// from their documentation; a form it does not confirm is refused.

// groupingMix says which GROUP BY lists may hold ROLLUP(), CUBE() or
// GROUPING SETS next to another key.
type groupingMix uint8

const (
	mixAny          groupingMix = iota // any mix of plain keys and grouping forms
	mixNone                            // a grouping form is the whole GROUP BY
	mixTrailing                        // plain keys, then one ROLLUP() or CUBE() (Redshift partial ROLLUP / CUBE)
	mixTrailingSets                    // plain keys, then one ROLLUP(), CUBE() or GROUPING SETS (Snowflake)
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
	rowItems           bool // a row value (a, b) as an element of ROLLUP(), CUBE() or a grouping set
	// rowKeys: a row value (a, b) as a GROUP BY key. Without it the row is
	// written as its elements, which group the same rows.
	rowKeys bool
	// rowPositions: an integer inside a row value key is a select-list
	// position (PostgreSQL: GROUP BY (1, a) is GROUP BY 1, a); Oracle and
	// ClickHouse read it as a constant.
	rowPositions  bool
	rollupOrderBy bool // ROLLUP with ORDER BY in the same SELECT
	grouping      groupingFunc
	positions     bool // an integer GROUP BY key is a select-list position
	extConstants  bool // ... also inside ROLLUP(), CUBE() and GROUPING SETS
}

var groupingTargets = map[keywords.SQLDialect]groupingSupport{
	dPostgres: {rewriteWith: true, rollup: true, cube: true, sets: true, mix: mixAny,
		nestedRollup: true, nestedSets: true, rowItems: true, rowKeys: true, rowPositions: true,
		rollupOrderBy: true, positions: true, extConstants: true},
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
	// MySQL, MariaDB (error 1241), SQLite ("row value misused") and SQL
	// Server (error 102) have no row value GROUP BY key; PostgreSQL, Oracle
	// and ClickHouse group by its elements.
	dSQLServer: {withRollup: true, withCube: true, rollup: true, cube: true, sets: true, mix: mixAny,
		nestedRollup: true, rowItems: true, rollupOrderBy: true},
	dOracle: {rewriteWith: true, rollup: true, cube: true, sets: true, mix: mixAny,
		nestedRollup: true, rowItems: true, rowKeys: true, rollupOrderBy: true},
	// Snowflake: GROUP BY [groupItem, ...,] ROLLUP|CUBE|GROUPING SETS (...),
	// where groupItem is a column alias, a position or an expression and a
	// grouping set is one groupItem or a parenthesized list of them
	// (docs.snowflake.com/en/sql-reference/constructs/group-by,
	// .../group-by-rollup, .../group-by-cube, .../group-by-grouping-sets).
	// Nested grouping forms, row values and other mixes are not documented.
	dSnowflake: {rewriteWith: true, rollup: true, cube: true, sets: true, mix: mixTrailingSets,
		rollupOrderBy: true, positions: true, extConstants: true},
	// ClickHouse: each grouping form only as the whole GROUP BY (Code 62),
	// and none inside GROUPING SETS.
	dClickHouse: {withRollup: true, withCube: true, withTotals: true, rollup: true, cube: true, sets: true,
		mix: mixNone, rowItems: true, rowKeys: true, rollupOrderBy: true, positions: true, extConstants: true},
	// BigQuery: GROUP BY is plain items, ALL, GROUPING SETS, ROLLUP, CUBE
	// or (); GROUPING SETS may hold ROLLUP and CUBE; column ordinals are
	// groupable items.
	keywords.DialectBigQuery: {rewriteWith: true, rollup: true, cube: true, sets: true, mix: mixNone,
		nestedRollup: true, rowItems: true, rollupOrderBy: true, positions: true, extConstants: true},
	// Redshift: GROUP BY expr, ..., ROLLUP|CUBE(...) (partial ROLLUP and
	// CUBE), nested grouping inside GROUPING SETS, and no constant as a
	// grouping column of an aggregation extension.
	// Neither documents a row value GROUP BY key, so it is written as its
	// elements. For both, a statement without GROUP BY is not walked
	// (targetCheckNeeded).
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
	substituteAliasKeys(s, w.from, w.to)
	flattenRowKeys(s, g, w.from)
	// A ClickHouse WITH ROLLUP / WITH CUBE is refused below, not rewritten.
	if w.from != dClickHouse {
		rewriteGroupingModifiers(s, g)
	}
	e := groupingRefusal(s, g, w.from)
	if e == nil {
		return
	}
	e.Target = w.to
	switch {
	case e.defaults:
		e.Reason = fmt.Sprintf("%s in %s fills the subtotal rows' keys with the type's default value (0, '') unless the key is Nullable, where %s returns NULL",
			e.Construct, w.from, w.to)
	case e.meaning:
		e.Reason = fmt.Sprintf("%s in %s does not mean the same in %s, which reads it as a select-list position",
			e.Construct, w.from, w.to)
	case e.manual:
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
	// meaning: the target runs the construct with another meaning than the
	// source (an integer key read as a select-list position).
	meaning bool
	// defaults: a ClickHouse grouping form, whose subtotal rows hold the
	// key type's default value where the target has NULL.
	defaults bool
}

func refuseGrouping(construct, hint string, manual bool) *groupingError {
	return &groupingError{UnsupportedConstructError: UnsupportedConstructError{Construct: construct, Hint: hint}, manual: manual}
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
	if !g.rollupToWith || len(s.OrderBy) > 0 {
		return
	}
	if r := rollupAsWith(s); r != nil {
		s.GroupBy = r.Expressions
		s.EnsureExtras().GroupByModifiers.WithRollup = true
	}
}

// rollupAsWith returns the ROLLUP(...) of a GROUP BY that is that one
// ROLLUP over single values and no modifier, which WITH ROLLUP can spell;
// otherwise nil. ORDER BY is not looked at.
func rollupAsWith(s *ast.SelectStatement) *ast.RollupExpression {
	if len(s.GroupBy) != 1 {
		return nil
	}
	r, ok := s.GroupBy[0].(*ast.RollupExpression)
	if !ok || r == nil || !plainGroupingList(r.Expressions) {
		return nil
	}
	if x := s.Extras; x != nil && (!x.GroupByModifiers.IsZero() || x.GroupByModifiers.Distinct) {
		return nil
	}
	return r
}

// flattenRowKeys writes a row value GROUP BY key (a, b) as its elements a, b
// for a target without row keys: grouping by the row and by its elements
// gives the same groups. An integer element is a select-list position in
// PostgreSQL (GROUP BY (1, 2) is GROUP BY 1, 2) but a constant in Oracle and
// ClickHouse, so a row holding one is written out only from PostgreSQL. A
// row next to a trailing modifier is left whole too: WITH ROLLUP over (a, b)
// has one level for the row, not one per element. groupingRefusal refuses
// the rows left.
func flattenRowKeys(s *ast.SelectStatement, g groupingSupport, from keywords.SQLDialect) {
	if g.rowKeys || !hasRowKey(s.GroupBy) {
		return
	}
	if x := s.Extras; x != nil && !x.GroupByModifiers.IsZero() {
		return
	}
	if from != dPostgres && rowKeyConstant(s.GroupBy) {
		return
	}
	var flat []ast.Expression
	var add func(list []ast.Expression)
	add = func(list []ast.Expression) {
		for _, e := range list {
			if t, ok := e.(*ast.TupleExpression); ok && t != nil {
				add(t.Expressions)
				continue
			}
			flat = append(flat, e)
		}
	}
	add(s.GroupBy)
	s.GroupBy = flat
}

// rowKeyConstant reports whether a row value key in list holds an integer.
func rowKeyConstant(list []ast.Expression) bool {
	for _, e := range list {
		t, ok := e.(*ast.TupleExpression)
		if !ok || t == nil {
			continue
		}
		for _, x := range t.Expressions {
			if l, ok := x.(*ast.LiteralValue); ok && l != nil && l.Type == "int" {
				return true
			}
		}
		if rowKeyConstant(t.Expressions) {
			return true
		}
	}
	return false
}

// hasRowKey reports whether list holds a non-empty row value key.
func hasRowKey(list []ast.Expression) bool {
	for _, e := range list {
		if t, ok := e.(*ast.TupleExpression); ok && t != nil && len(t.Expressions) > 0 {
			return true
		}
	}
	return false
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

// groupingCheck is a target row applied to a statement from one source.
type groupingCheck struct {
	groupingSupport
	// constKeys: the source does not read an integer GROUP BY key as a
	// select-list position. Oracle (group_by_position_enabled FALSE, the
	// default) reads it as a constant, also inside ROLLUP(), CUBE() and
	// GROUPING SETS; SQL Server rejects it anywhere (error 164).
	constKeys bool
}

// Refusals of an integer GROUP BY key whose meaning the target would change.
const (
	integerKey      = "integer GROUP BY key"
	integerRowKey   = "integer inside a row value GROUP BY key"
	integerKeyHint  = "group by the column or expression it stands for, or drop a constant key"
	groupingSetsRow = "a row value inside ROLLUP(...), CUBE(...) or GROUPING SETS"
)

// groupingRefusal returns the first grouping form of s that target row g
// cannot run, or would run with another meaning than source from, or nil.
func groupingRefusal(s *ast.SelectStatement, g groupingSupport, from keywords.SQLDialect) *groupingError {
	var m ast.GroupByModifiers
	if s.Extras != nil {
		m = s.Extras.GroupByModifiers
	}
	if m.WithTotals && !g.withTotals {
		return modifierRefusal(ast.GroupByModifiers{WithTotals: true}, g)
	}
	// ClickHouse fills the key columns of a subtotal row with the type's
	// default value unless the key is Nullable (group_by_use_nulls is off
	// by default): GROUP BY a WITH ROLLUP over a = 1, 2 gives the total row
	// as a = 0, where every other engine gives NULL. Checked on the live
	// engine for WITH ROLLUP, WITH CUBE, ROLLUP(), CUBE() and GROUPING SETS.
	// The key types are not known here, so the form is refused.
	if from == dClickHouse {
		if name := groupingFormName(s.GroupBy, m); name != "" {
			e := refuseGrouping(name, clickHouseDefaultsHint, false)
			e.defaults = true
			return e
		}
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
	if !g.rowKeys && hasRowKey(s.GroupBy) {
		if !m.IsZero() {
			return refuseGrouping("a row value GROUP BY key with WITH ROLLUP or WITH CUBE", groupingLevelsHint, true)
		}
		return refuseGrouping("a row value GROUP BY key holding a constant",
			"write the row's columns as separate GROUP BY keys", true)
	}
	// Only PostgreSQL reads an integer inside a row key as a position.
	if g.rowPositions && from != dPostgres && rowKeyConstant(s.GroupBy) {
		return refuseMeaning(integerRowKey)
	}
	// The GROUP BY keys are checked first: a form the target does not have
	// is refused for itself, since sorting outside would not help. A
	// ROLLUP() that becomes WITH ROLLUP once the ORDER BY is moved out
	// (MariaDB) counts as one the target has.
	lg := groupingCheck{g, from == dOracle || from == dSQLServer}
	if g.rollupToWith && rollupAsWith(s) != nil {
		lg.rollup = true
	}
	if e := groupingListRefusal(s.GroupBy, lg); e != nil {
		return e
	}
	if hasRollup && len(s.OrderBy) > 0 && !g.rollupOrderBy {
		return refuseGrouping(rollupName(s.GroupBy, m)+" with ORDER BY",
			"sort in an enclosing SELECT: SELECT * FROM (...) AS s ORDER BY ...", true)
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

// rollupName names the first ROLLUP or CUBE of a SELECT, in its spelling.
func rollupName(list []ast.Expression, m ast.GroupByModifiers) string {
	switch {
	case m.WithRollup:
		return "GROUP BY ... WITH ROLLUP"
	case m.WithCube:
		return "GROUP BY ... WITH CUBE"
	}
	for _, k := range list {
		if _, ok := k.(*ast.CubeExpression); ok {
			return "GROUP BY CUBE(...)"
		}
		if _, ok := k.(*ast.RollupExpression); ok {
			break
		}
	}
	return "GROUP BY ROLLUP(...)"
}

// clickHouseDefaultsHint is the manual translation of a ClickHouse grouping
// form.
const clickHouseDefaultsHint = "with Nullable keys the same form gives the same rows; " +
	"otherwise wrap each key in the target's select list in COALESCE(key, <default>)"

// groupingFormName names the first grouping form of a SELECT (a trailing
// WITH ROLLUP / WITH CUBE, then ROLLUP(), CUBE() or GROUPING SETS), or "".
func groupingFormName(list []ast.Expression, m ast.GroupByModifiers) string {
	if m.WithRollup || m.WithCube {
		return rollupName(list, m)
	}
	for _, k := range list {
		switch k.(type) {
		case *ast.RollupExpression, *ast.CubeExpression:
			return rollupName(list, m)
		case *ast.GroupingSetsExpression:
			return "GROUP BY GROUPING SETS (...)"
		}
	}
	return ""
}

func refuseMeaning(construct string) *groupingError {
	e := refuseGrouping(construct, integerKeyHint, false)
	e.meaning = true
	return e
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
func groupingListRefusal(list []ast.Expression, g groupingCheck) *groupingError {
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
	case mixTrailing, mixTrailingSets:
		if exts != 1 {
			return false
		}
		switch list[len(list)-1].(type) {
		case *ast.RollupExpression, *ast.CubeExpression:
			return true
		case *ast.GroupingSetsExpression:
			return mix == mixTrailingSets
		}
	}
	return false
}

// groupingItemsRefusal checks the elements of a ROLLUP() or CUBE().
func groupingItemsRefusal(items []ast.Expression, g groupingCheck) *groupingError {
	for _, it := range items {
		if e := groupingItemRefusal(it, g); e != nil {
			return e
		}
	}
	return nil
}

// groupingItemRefusal checks one element of a ROLLUP(), CUBE() or grouping
// set: a single value or a row value.
func groupingItemRefusal(it ast.Expression, g groupingCheck) *groupingError {
	t, ok := it.(*ast.TupleExpression)
	if !ok || t == nil {
		return positionRefusal(it, g, true)
	}
	if !g.rowItems {
		return refuseGrouping(groupingSetsRow, groupingLevelsHint, true)
	}
	for _, x := range t.Expressions {
		if e := positionRefusal(x, g, true); e != nil {
			return e
		}
	}
	return nil
}

// groupingSetsRefusal checks the sets of a GROUPING SETS.
func groupingSetsRefusal(gs *ast.GroupingSetsExpression, g groupingCheck) *groupingError {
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
				e = groupingItemRefusal(it, g)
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
// read it as a select-list position (inExt: inside a grouping form), or
// reads it as one when the source does not.
func positionRefusal(k ast.Expression, g groupingCheck, inExt bool) *groupingError {
	l, ok := k.(*ast.LiteralValue)
	if !ok || l == nil || l.Type != "int" {
		return nil
	}
	switch {
	case !g.positions:
		return refuseGrouping("GROUP BY position", positionHint, true)
	case inExt && !g.extConstants:
		return refuseGrouping("GROUP BY position inside ROLLUP, CUBE or GROUPING SETS", positionHint, true)
	case g.constKeys:
		return refuseMeaning(integerKey)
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
