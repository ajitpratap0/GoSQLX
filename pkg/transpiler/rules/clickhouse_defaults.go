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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// ClickHouse fills two kinds of missing values with the type's default value
// (0 or '') where every other engine returns NULL (#1050, checked on
// ClickHouse 26.11 and PostgreSQL 17): LAG and LEAD past the edge of the
// partition, and the grouping columns of ROLLUP, CUBE and GROUPING SETS
// subtotal rows. Both are written for ClickHouse with the NULL the source
// returns.

// lagLeadNullStep gives LAG and LEAD without a default value an explicit
// NULL default for ClickHouse (#1050). Every other engine returns NULL past
// the edge of the partition; ClickHouse returns the type's default value (0
// or ”): on ClickHouse 26.11, lag(v) OVER (ORDER BY id) is 0 on the first
// row and lag(v, 1, NULL) is NULL, like PostgreSQL's LAG(v).
//
//	PostgreSQL: SELECT LAG(v) OVER (ORDER BY id), LEAD(v, 2) OVER (ORDER BY id) FROM t
//	ClickHouse: SELECT LAG(v, 1, NULL) OVER (ORDER BY id), LEAD(v, 2, NULL) OVER (ORDER BY id) FROM t
var lagLeadNullStep = exprStep(isLagLeadWithoutDefault, func(e ast.Expression) (ast.Expression, error) {
	if !isLagLeadWithoutDefault(e) {
		return e, nil
	}
	f := e.(*ast.FunctionCall)
	args := make([]ast.Expression, 0, 3)
	args = append(args, f.Arguments...)
	if len(args) == 1 {
		args = append(args, intLit(1))
	}
	f.Arguments = append(args, &ast.LiteralValue{Type: "null"})
	return f, nil
})

// isLagLeadWithoutDefault reports whether n is a LAG or LEAD window call with
// one or two arguments (no default value).
func isLagLeadWithoutDefault(n ast.Node) bool {
	f, ok := n.(*ast.FunctionCall)
	if !ok || f == nil || f.Over == nil || len(f.Arguments) == 0 || len(f.Arguments) > 2 {
		return false
	}
	return strings.EqualFold(f.Name, "LAG") || strings.EqualFold(f.Name, "LEAD")
}

// clickHouseLagLeadStep refuses, for every target but ClickHouse, a
// ClickHouse LAG, LEAD, lagInFrame or leadInFrame window call whose result
// the target would compute differently (#1050).
//
// Without a default argument, ClickHouse returns the column type's default
// past the edge of the window (0 for Int32, an empty string for String) when the column is
// not Nullable, and NULL when it is; every other engine returns NULL. The tree
// does not know whether the column is Nullable, so neither copying the call
// nor adding a default is right for both: the caller writes the default
// (lag(v, 1, 0) or lag(v, 1, NULL)), which every engine reads the same way.
// Checked on ClickHouse 26.11: lag(v) over an Int32 column is 0 on the first
// row, over a Nullable(Int32) column NULL.
//
// lagInFrame and leadInFrame exist only in ClickHouse and read only rows
// inside the window frame (leadInFrame with the default frame sees the next
// row only when it is a peer), so they are refused whatever their arguments.
func clickHouseLagLeadStep(to keywords.SQLDialect) step {
	return exprStep(isClickHouseLagLead, func(e ast.Expression) (ast.Expression, error) {
		if !isClickHouseLagLead(e) {
			return e, nil
		}
		f := e.(*ast.FunctionCall)
		name := f.Name
		if strings.EqualFold(name, "lagInFrame") || strings.EqualFold(name, "leadInFrame") {
			return nil, fmt.Errorf("ClickHouse %s() reads only rows inside the window frame and cannot be transpiled to %s; write LAG or LEAD with an explicit default (lag(v, 1, 0)) if the frame holds the row it reads", name, to)
		}
		if len(f.Arguments) < 3 {
			return nil, fmt.Errorf("ClickHouse %s() without a default value returns the column type's default (0, '') past the window edge for a column that is not Nullable, where %s returns NULL, and cannot be transpiled to %s; write the default explicitly: %s(v, 1, 0) or %s(v, 1, NULL)", name, to, to, name, name)
		}
		return e, nil
	})
}

// isClickHouseLagLead reports whether n is a LAG, LEAD, lagInFrame or
// leadInFrame window call that clickHouseLagLeadStep refuses.
func isClickHouseLagLead(n ast.Node) bool {
	f, ok := n.(*ast.FunctionCall)
	if !ok || f == nil || f.Over == nil {
		return false
	}
	switch strings.ToLower(f.Name) {
	case "laginframe", "leadinframe":
		return true
	case "lag", "lead":
		return len(f.Arguments) < 3
	}
	return false
}

// GroupByUseNulls makes ClickHouse return NULL, as the other engines do, for
// the grouping columns a ROLLUP, CUBE or GROUPING SETS subtotal row leaves out
// (ClickHouse returns 0 or ” by default): it adds the query-level setting
// group_by_use_nulls = 1 to the outermost SELECT (to the INSERT of an INSERT
// ... SELECT), which ClickHouse applies to the whole query, subqueries
// included.
//
//	PostgreSQL: SELECT g, SUM(v) FROM t GROUP BY ROLLUP(g)
//	ClickHouse: SELECT g, SUM(v) FROM t GROUP BY ROLLUP(g) SETTINGS group_by_use_nulls = 1
//
// A statement without such a place for the setting (a set operation whose
// last operand is parenthesized, CREATE TABLE ... AS) is left as written.
func GroupByUseNulls(stmt ast.Statement) error {
	if stmt == nil || !hasGroupingSets(stmt) {
		return nil
	}
	var settings *[]ast.QuerySetting
	if ins, ok := stmt.(*ast.InsertStatement); ok && ins != nil {
		if ins.Query == nil {
			return nil
		}
		if ins.Extras == nil {
			ins.Extras = &ast.InsertDialectFields{}
		}
		settings = &ins.Extras.Settings
	} else if sel := outermostSelect(stmt); sel != nil {
		settings = &sel.Settings
	} else {
		return nil
	}
	for _, s := range *settings {
		if strings.EqualFold(s.Name, "group_by_use_nulls") {
			return nil
		}
	}
	*settings = append(*settings, ast.QuerySetting{Name: "group_by_use_nulls", Value: intLit(1)})
	return nil
}

// hasGroupingSets reports whether stmt groups by ROLLUP, CUBE or GROUPING
// SETS, or by GROUP BY ... WITH ROLLUP / WITH CUBE.
func hasGroupingSets(stmt ast.Statement) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.RollupExpression, *ast.CubeExpression, *ast.GroupingSetsExpression:
			found = true
		case *ast.SelectStatement:
			if x != nil && x.Extras != nil && (x.Extras.GroupByModifiers.WithRollup || x.Extras.GroupByModifiers.WithCube) {
				found = true
			}
		}
		return !found
	})
	return found
}

// outermostSelect returns the SELECT whose SETTINGS clause ends the query
// stmt, or nil.
func outermostSelect(stmt ast.Statement) *ast.SelectStatement {
	var q ast.Node = stmt
	for {
		switch x := q.(type) {
		case *ast.SelectStatement:
			return x
		case *ast.SetOperation:
			if x == nil || x.RightParenthesized || x.Tail != nil {
				return nil
			}
			q = x.Right
		default:
			return nil
		}
	}
}
