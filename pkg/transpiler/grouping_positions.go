// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// expandPositions replaces a select-list position in GROUP BY with the
// expression it stands for, where the target does not read positions there.
// Oracle and SQL Server read a constant, Redshift does inside ROLLUP.
// A key that cannot be written twice stays for groupingRefusal.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/select-group-by-transact-sql
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SELECT.html
func expandPositions(s *ast.SelectStatement, g groupingSupport, from keywords.SQLDialect) {
	if g.positions && g.extConstants || from == dOracle || from == dSQLServer {
		return
	}
	expand := func(list []ast.Expression) {
		for i, k := range list {
			if t, ok := k.(*ast.TupleExpression); ok && t != nil {
				for j, x := range t.Expressions {
					t.Expressions[j] = selectedKey(x, s.Columns)
				}
				continue
			}
			list[i] = selectedKey(k, s.Columns)
		}
	}
	if !g.positions {
		// A constant splits no group, so its position goes when another key
		// stays. As the last key it stays: without GROUP BY an aggregate
		// returns a row for empty input.
		keys := make([]ast.Expression, 0, len(s.GroupBy))
		for _, k := range s.GroupBy {
			if _, ok := k.(*ast.LiteralValue); ok {
				if item, _, ok := resolveSelectItem(k, s.Columns); ok && constantGroupKey(item, dSQLServer) {
					continue
				}
			}
			keys = append(keys, selectedKey(k, s.Columns))
		}
		if len(keys) > 0 {
			s.GroupBy = keys
		}
	}
	for _, k := range s.GroupBy {
		switch x := k.(type) {
		case *ast.RollupExpression:
			expand(x.Expressions)
		case *ast.CubeExpression:
			expand(x.Expressions)
		case *ast.GroupingSetsExpression:
			for _, set := range x.Sets {
				expand(set)
			}
		}
	}
}

// selectedKey returns a copy of the select-list expression at position k, or
// k itself when it is no position or the expression is no grouping key. An
// alias stays: a column of the same name would go before it.
func selectedKey(k ast.Expression, cols []ast.Expression) ast.Expression {
	if _, ok := k.(*ast.LiteralValue); !ok {
		return k
	}
	item, _, ok := resolveSelectItem(k, cols)
	if !ok || !repeatableCondition(item) {
		return k
	}
	column := false
	ast.Inspect(item, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Identifier:
			column = true
		case *ast.SelectStatement, *ast.SetOperation:
			ok = false
		case *ast.FunctionCall:
			if x.Over != nil || isAggregateName(x.Name) {
				ok = false
			}
		}
		return ok
	})
	// SQL Server accepts no key without a column.
	if !ok || !column {
		return k
	}
	if c, copied := cloneExpression(item); copied {
		return c
	}
	return k
}
