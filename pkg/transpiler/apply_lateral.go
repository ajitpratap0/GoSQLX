// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"reflect"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

const lateralHint = "join a derived table with ROW_NUMBER() OVER (PARTITION BY ... ORDER BY ...) and filter on the row number = n"

// A comma before LATERAL supplies the left operand of CROSS APPLY.
// Spell the whole comma list as joins so all preceding tables stay visible.
// https://www.postgresql.org/docs/current/queries-table-expressions.html#QUERIES-LATERAL
// https://learn.microsoft.com/en-us/sql/t-sql/queries/from-transact-sql
func (q *queryForms) lateralFrom(s *ast.SelectStatement) {
	convert := false
	for i := range s.From {
		r := &s.From[i]
		if !r.Lateral {
			continue
		}
		switch {
		case r.TableFunc != nil:
			q.tableFunction(r, "LATERAL", s.Pos)
		case q.to == dPostgres || q.to == dMySQL || q.to == dSnowflake || q.to == dOracle:
			continue
		case i == 0:
			if independentTable(r.Subquery) && q.to != dBigQuery && q.to != dRedshift {
				r.Lateral = false
				if len(s.Joins) > 0 {
					s.Joins[0].Left.Lateral = false
				}
			} else {
				q.noLateral("LATERAL", s.Pos)
			}
		default:
			convert = true
		}
	}
	if !convert {
		return
	}
	joins := make([]ast.JoinClause, 0, len(s.From)-1+len(s.Joins))
	for _, r := range s.From[1:] {
		joins = append(joins, ast.JoinClause{Type: "CROSS", Right: r, Pos: s.Pos})
	}
	s.From = s.From[:1]
	s.Joins = append(joins, s.Joins...)
}

func (q *queryForms) tableFunction(r *ast.TableReference, kind string, pos models.Location) {
	q.refuse(pos, kind+" "+r.TableFunc.Name+"()", "replace the table function with a query that produces the same rows")
}

func (q *queryForms) noLateral(kind string, pos models.Location) {
	// Neither FROM grammar documents a correlated LATERAL inline view with LIMIT.
	// https://docs.aws.amazon.com/redshift/latest/dg/r_FROM_clause30.html
	// https://cloud.google.com/bigquery/docs/reference/standard-sql/query-syntax#correlated_join_operation
	switch q.to {
	case dRedshift:
		kind += " in Redshift"
	case dBigQuery:
		kind += " in BigQuery"
	}
	q.refuse(pos, kind, lateralHint)
}

// APPLY evaluates the right side per left row. OUTER APPLY also supplies
// a NULL-extended row when the right side is empty.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/from-transact-sql#use-apply
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SELECT.html
func (q *queryForms) applyJoin(j *ast.JoinClause) {
	r := &j.Right
	apply := j.Type == "CROSS APPLY" || j.Type == "OUTER APPLY"
	if !apply && !r.Lateral {
		return
	}
	kind := "LATERAL"
	if apply {
		kind = j.Type
	}
	if r.TableFunc != nil {
		q.tableFunction(r, kind, j.Pos)
		return
	}
	if !apply && (q.to == dPostgres || q.to == dMySQL || q.to == dOracle || q.to == dSnowflake) {
		return
	}
	if (r.Subquery == nil && r.SetSubquery == nil) || len(j.Using) > 0 ||
		(!apply && j.Type != "CROSS" && j.Type != "INNER" && j.Type != "LEFT") {
		q.noLateral(kind, j.Pos)
		return
	}
	switch q.to {
	case dBigQuery, dRedshift:
		q.noLateral(kind, j.Pos)
	case dOracle:
		// Oracle reads both forms.
		return
	case dSQLServer:
		if apply {
			return
		}
		if !applyCondition(j) {
			q.noLateral(kind, j.Pos)
			return
		}
		r.Lateral = false
		j.Comma = false
		if j.Type == "LEFT" {
			j.Type = "OUTER APPLY"
		} else {
			j.Type = "CROSS APPLY"
		}
		j.Condition = nil
	case dPostgres, dMySQL, dSnowflake:
		// MySQL accepts a search condition including TRUE. Snowflake's
		// restriction on ON with lateral table functions does not apply to views.
		// https://dev.mysql.com/doc/refman/8.4/en/lateral-derived-tables.html
		// https://dev.mysql.com/doc/refman/8.4/en/boolean-literals.html
		// https://docs.snowflake.com/en/sql-reference/constructs/join-lateral
		r.Lateral = true
		plainApply(j)
	default:
		if !independentTable(r.Subquery) {
			q.noLateral(kind, j.Pos)
			return
		}
		// ClickHouse otherwise fills unmatched columns with their type defaults.
		// https://clickhouse.com/docs/operations/settings/settings#join_use_nulls
		if q.to == dClickHouse && (j.Type == "LEFT" || j.Type == "OUTER APPLY") {
			if q.root == nil {
				q.noLateral(kind, j.Pos)
				return
			}
			if !q.joinNulls {
				q.root.Settings = append(q.root.Settings, ast.QuerySetting{Name: "join_use_nulls", Value: intLiteral("1")})
				q.joinNulls = true
			}
		}
		r.Lateral = false
		if j.Type == "INNER" && onTrue(j.Condition) {
			j.Type, j.Condition = "CROSS", nil
		}
		if apply {
			plainApply(j)
		}
	}
}

func onTrue(cond ast.Expression) bool {
	l, ok := withoutParens(cond).(*ast.LiteralValue)
	return ok && l.Type == "bool" && strings.EqualFold(literalText(l), "true")
}

func plainApply(j *ast.JoinClause) {
	if j.Type == "OUTER APPLY" {
		j.Type = "LEFT"
		j.Condition = trueLiteral()
	} else {
		j.Type = "CROSS"
	}
}

// Only a reference to a table in this query block proves that a column
// cannot bind outside it. Nested scopes and unknown calls need a catalog.
func independentTable(s *ast.SelectStatement) bool {
	if s == nil || s.With != nil {
		return false
	}
	ok := true
	ast.Inspect(s, func(n ast.Node) bool {
		if !ok {
			return false
		}
		switch x := n.(type) {
		case *ast.SelectStatement:
			ok = x == s
		case *ast.SetOperation:
			ok = false
		case *ast.Identifier:
			ok = x.Table != "" && !x.Quotes.Part(1) && localQualifier(s, x.Table)
		case *ast.FunctionCall:
			ok = repeatable(x)
		}
		return ok
	})
	return ok
}

func localQualifier(s *ast.SelectStatement, name string) bool {
	matches := func(r *ast.TableReference) bool {
		if r.Alias != "" {
			return !r.AliasQuote.Part(0) && r.Alias == name
		}
		return !r.NameQuote.Part(0) && (r.Name == name || strings.HasSuffix(r.Name, "."+name))
	}
	for i := range s.From {
		if matches(&s.From[i]) {
			return true
		}
	}
	for i := range s.Joins {
		if matches(&s.Joins[i].Right) {
			return true
		}
	}
	return false
}

// selectHasAnalytics ignores functions that belong to an inner SELECT.
func selectHasAnalytics(s *ast.SelectStatement) bool {
	if len(s.Windows) > 0 {
		return true
	}
	for _, e := range s.Columns {
		if agg, win, _ := exprKinds(e); agg || win {
			return true
		}
	}
	for _, o := range s.OrderBy {
		if agg, win, _ := exprKinds(o.Expression); agg || win {
			return true
		}
	}
	return false
}

// ON filters the completed right input. Move it inside only when doing so
// preserves both the result rows and the bindings of the condition.
// https://www.postgresql.org/docs/current/sql-select.html#SQL-FROM
func applyCondition(j *ast.JoinClause) bool {
	r := &j.Right
	s := r.Subquery
	limited := s == nil || s.Top != nil || s.Fetch != nil || s.HasLimit() || s.HasOffset()
	if !limited && len(s.OrderBy) > 0 {
		// SQL Server requires TOP or OFFSET for a derived ORDER BY.
		// https://learn.microsoft.com/en-us/sql/t-sql/queries/select-order-by-clause-transact-sql
		s.Offset = new(int)
	}
	cond := j.Condition
	if cond == nil || onTrue(cond) {
		return true
	}
	if !limited && !s.Distinct && len(s.DistinctOnColumns) == 0 && len(s.GroupBy) == 0 && s.Having == nil && s.Qualify == nil && !selectHasAnalytics(s) {
		if filter := applyFilter(r, cond); filter != nil {
			if s.Where != nil {
				filter = joinAnd([]ast.Expression{andOperand(s.Where), andOperand(filter)})
			}
			s.Where = filter
			return true
		}
	}
	if r.Alias == "" {
		return false
	}
	inner := *r
	inner.Lateral = false
	r.Subquery = &ast.SelectStatement{Pos: j.Pos, Columns: []ast.Expression{&ast.Identifier{Name: "*"}}, From: []ast.TableReference{inner}, Where: cond}
	r.SetSubquery = nil
	r.ColumnAliases = nil
	return true
}

func andOperand(e ast.Expression) ast.Expression {
	if b, ok := e.(*ast.BinaryExpression); ok && strings.EqualFold(b.Operator, "OR") {
		return paren(e)
	}
	return e
}

// The derived table alias does not exist in its own WHERE. Substitute the
// projected expressions and keep outer references only if not shadowed.
func applyFilter(r *ast.TableReference, cond ast.Expression) ast.Expression {
	s := r.Subquery
	if r.ColumnAliases != nil || len(s.From) > 1 || len(s.Joins) != 0 {
		return nil
	}
	if _, _, sub := exprKinds(cond); sub {
		return nil
	}
	filter, ok := cloneExpression(cond)
	if !ok {
		return nil
	}
	walkExpr(reflect.ValueOf(&filter).Elem(), func(parent any, slot reflect.Value, id *ast.Identifier) bool {
		if !ok || id.Table == "" || id.Quotes.Part(1) || id.Quotes.Part(0) || r.AliasQuote.Part(0) {
			ok = false
			return false
		}
		if id.Table != r.Alias {
			if strings.EqualFold(id.Table, r.Alias) {
				ok = false
				return false
			}
			if len(s.From) == 0 {
				return false
			}
			t := s.From[0]
			local := t.Alias
			if local == "" {
				local = t.Name[strings.LastIndexByte(t.Name, '.')+1:]
			}
			ok = !strings.EqualFold(local, id.Table) && !strings.EqualFold(t.Name, id.Table)
			return false
		}
		for _, c := range s.Columns {
			if star, isID := c.(*ast.Identifier); isID && star.Name == "*" && len(s.Columns) == 1 && len(s.From) == 1 && (star.Table == "" || localQualifier(s, star.Table)) {
				ok = setSlot(slot, columnName(id))
				return ok
			}
			if columnNameOf(c) == id.Name {
				e, _, _ := unalias(c)
				if repeatable(e) && !tooLargeToRepeat(e) {
					ok = setSlot(slot, groupUnder(parent, cloneExpr(e)))
					return ok
				}
			}
		}
		ok = false
		return false
	})
	if !ok {
		return nil
	}
	return filter
}
