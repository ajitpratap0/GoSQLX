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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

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
// calls is false when the statement cannot hold a GROUPING() call.
func groupingRefusal(s *ast.SelectStatement, g groupingSupport, from keywords.SQLDialect, calls bool) *groupingError {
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
	// The SELECT is searched for a GROUPING() call only where the target
	// would refuse one.
	if !calls || g.grouping == groupingAny || (g.grouping == groupingWithRollup && hasRollup) {
		return nil
	}
	call := groupingCall(s)
	if call == nil {
		return nil
	}
	var e *groupingError
	if g.grouping == groupingNone {
		e = refuseGrouping("GROUPING()", "", false)
	} else {
		e = refuseGrouping("GROUPING() without ROLLUP", "it is 0 on every row of a GROUP BY without ROLLUP", true)
	}
	e.Pos = call.Pos
	return e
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
