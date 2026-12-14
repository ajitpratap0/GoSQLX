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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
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
