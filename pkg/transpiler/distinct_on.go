// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"slices"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// DISTINCT ON retains the first row of each group, including one group
// for NULL keys. Without ORDER BY the choice within a partition is arbitrary.
// https://www.postgresql.org/docs/current/sql-select.html#SQL-DISTINCT
// https://www.postgresql.org/docs/current/tutorial-window.html
// https://learn.microsoft.com/en-us/sql/t-sql/functions/row-number-transact-sql
func (q *queryForms) distinctOn(s *ast.SelectStatement) {
	if q.operands[s] {
		q.refuse(s.Pos, "DISTINCT ON in a set operation", "rank the rows in a separate SELECT before the set operation")
		return
	}
	if len(s.GroupBy) > 0 || s.Having != nil || s.Qualify != nil || s.For != nil || selectHasAnalytics(s) {
		q.refuse(s.Pos, "DISTINCT ON", "apply DISTINCT ON in a separate SELECT after grouping or window calculations")
		return
	}
	names := make(map[string]bool)
	outer := ast.QueryTailFrom(s).Select()
	outer.OrderBy = slices.Clone(s.OrderBy)
	outer.Pos, outer.With = s.Pos, s.With
	if q.to == dSQLServer {
		// A derived ORDER BY requires TOP or OFFSET. FETCH cannot take zero
		// rows, so use TOP 0 when an offset cannot affect the empty result.
		// https://learn.microsoft.com/en-us/sql/t-sql/queries/select-order-by-clause-transact-sql
		if s != q.root && len(s.OrderBy) > 0 && !s.HasLimit() && !s.HasOffset() && s.Fetch == nil {
			outer.Offset = new(int)
		}
		if s.Limit != nil && *s.Limit == 0 && s.Offset != nil {
			outer.Offset = nil
		}
	}
	before := len(q.found)
	for _, c := range s.Columns {
		name := columnNameOf(c)
		switch {
		case isStarItem(c):
			q.refuse(s.Pos, "DISTINCT ON with *", "list the columns explicitly")
		case name == "":
			q.refuse(s.Pos, "DISTINCT ON with an unnamed expression", "give each expression a column alias with AS")
		case names[strings.ToLower(name)]:
			q.refuse(s.Pos, "DISTINCT ON with repeated column name "+name, "give each column a different alias")
		default:
			names[strings.ToLower(name)] = true
			outer.Columns = append(outer.Columns, outputColumn(c))
		}
	}
	if len(q.found) != before {
		return
	}
	unique := func(base string) string {
		name := base
		for i := 2; names[name]; i++ {
			name = base + "_" + strconv.Itoa(i)
		}
		names[name] = true
		return name
	}
	inner := *s
	inner.With = nil
	inner.Distinct = false
	inner.DistinctOnColumns = nil
	window := &ast.WindowSpec{}
	for _, key := range s.DistinctOnColumns {
		key = distinctKey(key, s.Columns)
		if !repeatable(key) || tooLargeToRepeat(key) {
			q.refuse(s.Pos, "DISTINCT ON key", "compute the key once in a derived table and refer to it by name")
			continue
		}
		window.PartitionBy = append(window.PartitionBy, cloneExpr(key))
		if len(s.OrderBy) == 0 {
			window.OrderBy = append(window.OrderBy, ast.OrderByExpression{Expression: q.rankKey(key), Ascending: true})
		}
	}
	row := unique("distinct_on_row")
	rank := &ast.FunctionCall{Name: "ROW_NUMBER", Over: window}
	inner.Columns = append(inner.Columns, &ast.AliasedExpression{Expr: rank, Alias: row})
	// NULL placement has already added any CASE keys. Rank and sort by the
	// same expressions, exposing only their names to the outer ORDER BY.
	for i, order := range s.OrderBy {
		key := distinctKey(order.Expression, s.Columns)
		if order.UsingOperator != "" || !repeatableSortKey(key) || tooLargeToRepeat(key) {
			q.refuse(s.Pos, "DISTINCT ON with ORDER BY", "order by repeatable expressions or named input columns")
			continue
		}
		order.Expression = q.rankKey(key)
		window.OrderBy = append(window.OrderBy, order)
		var out *ast.Identifier
		text := exprText(key)
		for _, c := range s.Columns {
			e, _, _ := unalias(c)
			if key == e || text != "" && text == exprText(e) {
				out = outputColumn(c)
				break
			}
		}
		if out == nil {
			alias := unique("distinct_on_sort")
			inner.Columns = append(inner.Columns, &ast.AliasedExpression{Expr: cloneExpr(key), Alias: alias})
			out = &ast.Identifier{Name: alias}
		}
		outer.OrderBy[i].Expression = out
	}
	if len(q.found) != before {
		return
	}
	clearTail(&inner)
	outer.From = []ast.TableReference{{Subquery: &inner, Alias: "distinct_on"}}
	outer.Where = &ast.BinaryExpression{Left: &ast.Identifier{Name: row}, Operator: "=", Right: intLiteral("1")}
	*s = *outer
}

// SQL Server rejects a constant in a window ORDER BY. A scalar subquery
// supplies the same tie for every row without denoting a column position.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/select-over-clause-transact-sql
func (q *queryForms) rankKey(key ast.Expression) ast.Expression {
	if q.to == dSQLServer && constantGroupKey(key, dSQLServer) {
		return &ast.SubqueryExpression{Subquery: &ast.SelectStatement{Columns: []ast.Expression{&ast.LiteralValue{Type: "null"}}}}
	}
	return cloneExpr(key)
}

func outputColumn(c ast.Expression) *ast.Identifier {
	if a, ok := c.(*ast.AliasedExpression); ok {
		return &ast.Identifier{Name: a.Alias, Quotes: a.AliasQuote}
	}
	return columnName(c.(*ast.Identifier))
}

// PostgreSQL resolves output names and positions before evaluating the
// DISTINCT ON and ORDER BY keys. A window sees only input columns.
// https://www.postgresql.org/docs/current/sql-select.html#SQL-ORDERBY
func distinctKey(e ast.Expression, cols []ast.Expression) ast.Expression {
	if l, ok := e.(*ast.LiteralValue); ok && l.Type == "int" {
		x, _, _ := resolveSelectItem(e, cols)
		return x
	}
	if id, ok := e.(*ast.Identifier); ok && id.Table == "" {
		for _, c := range cols {
			if pgOrderName(id) == pgOrderName(outputColumn(c)) {
				x, _, _ := unalias(c)
				return x
			}
		}
	}
	return e
}

// The NULL rank built by nullOrderWalk.item tests a repeatable operand.
func repeatableSortKey(e ast.Expression) bool {
	if repeatable(e) {
		return true
	}
	c, ok := e.(*ast.CaseExpression)
	if !ok || c.Value != nil || len(c.WhenClauses) != 1 || !repeatable(c.ElseClause) {
		return false
	}
	w := c.WhenClauses[0]
	b, ok := w.Condition.(*ast.BinaryExpression)
	return ok && b.Operator == "IS NULL" && repeatable(b.Left) && repeatable(w.Result)
}
