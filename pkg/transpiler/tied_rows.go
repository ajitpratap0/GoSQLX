// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// translateTiedRows writes WITH TIES and a percentage of the rows in the
// target's own row limit, or as a filter on RANK and ROW_NUMBER. A query it
// leaves alone is refused by normalizeRowLimits.
//
// TOP and FETCH keep every row whose sort key ties with the last one, which
// are the rows with RANK() <= n. A percentage rounds the row count up, so row
// k is kept when (k-1)*100 < n*rows. That needs no division.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/top-transact-sql
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SELECT.html
// https://www.postgresql.org/docs/current/sql-select.html#SQL-LIMIT
// https://mariadb.com/docs/server/reference/sql-statements/data-manipulation/selecting-data/select-offset-fetch
// https://clickhouse.com/docs/sql-reference/statements/select/limit#limit-n-with-ties-modifier
func translateTiedRows(stmt ast.Statement, to keywords.SQLDialect) {
	// The sort order after a set operation belongs to the whole of it.
	operand := make(map[*ast.SelectStatement]bool)
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.SetOperation:
			for _, side := range []ast.Statement{s.Left, s.Right} {
				if q, ok := side.(*ast.SelectStatement); ok {
					operand[q] = true
				}
			}
		case *ast.SelectStatement:
			if !operand[s] {
				tiedRows(s, to)
			}
		}
		return true
	})
}

// rowLimit is the limit of a SELECT with WITH TIES or a percentage.
type rowLimit struct {
	count         int64
	percent, ties bool
}

func tiedLimit(s *ast.SelectStatement) (rowLimit, bool) {
	var l rowLimit
	ties := s.DialectExtras().LimitWithTies
	switch top, f := s.Top, s.Fetch; {
	case s.HasOffset() || f != nil && f.OffsetValue != nil:
		return l, false
	case top != nil && f == nil && !s.HasLimit():
		n, ok := decimalInt(top.Count)
		l = rowLimit{n, top.IsPercent, top.WithTies}
		return l, ok && (l.percent || l.ties)
	case f != nil && f.FetchValue != nil && top == nil && !s.HasLimit():
		l = rowLimit{*f.FetchValue, f.IsPercent, f.WithTies}
		return l, l.percent || l.ties
	case ties && s.Limit != nil && top == nil && f == nil:
		return rowLimit{count: int64(*s.Limit), ties: true}, true
	}
	return l, false
}

func tiedRows(s *ast.SelectStatement, to keywords.SQLDialect) {
	l, ok := tiedLimit(s)
	if !ok || l.count < 0 || l.count > 1<<31-1 || len(s.OrderBy) == 0 {
		return
	}
	n := l.count
	switch {
	case to == dSQLServer:
		clearLimit(s)
		s.Top = &ast.TopClause{Count: rowInt(n), IsPercent: l.percent, WithTies: l.ties, Parenthesized: true}
		return
	case to == dOracle, !l.percent && (to == dPostgres || to == dMariaDB || to == dGeneric || to == ""):
		clearLimit(s)
		s.Fetch = &ast.FetchClause{FetchType: "FIRST", FetchValue: &n, IsPercent: l.percent, WithTies: l.ties}
		return
	case !l.percent && to == dClickHouse:
		clearLimit(s)
		limit := int(n)
		s.Limit = &limit
		s.EnsureExtras().LimitWithTies = true
		return
	case to == dGeneric || to == "" || s.Distinct || s.Qualify != nil:
		return
	}
	saved := *s
	order, hint := windowOrder(s.OrderBy)
	if hint != "" {
		return
	}
	rank := call("ROW_NUMBER")
	if l.ties {
		rank = call("RANK")
	}
	rank.Over = &ast.WindowSpec{OrderBy: order}
	var filter ast.Expression = rowBinary(rank, "<=", rowInt(n))
	if l.percent {
		rows := call("COUNT", &ast.Identifier{Name: "*"})
		rows.Over = &ast.WindowSpec{}
		filter = rowBinary(rowBinary(paren(rowBinary(rank, "-", rowInt(1))), "*", rowInt(100)), "<", rowBinary(rowInt(n), "*", rows))
	}
	clearLimit(s)
	if hint := keepRows(s, rank, filter, to); hint != "" {
		*s = saved
	}
}

func clearLimit(s *ast.SelectStatement) {
	s.Top, s.Fetch, s.Limit = nil, nil, nil
	if s.DialectExtras().LimitWithTies {
		// The extras can be shared with a copy of the SELECT.
		x := *s.Extras
		x.LimitWithTies = false
		s.Extras = &x
	}
}

// windowOrder copies the sort order of a SELECT into a window.
func windowOrder(keys []ast.OrderByExpression) ([]ast.OrderByExpression, string) {
	var order []ast.OrderByExpression
	for _, k := range keys {
		if _, literal := k.Expression.(*ast.LiteralValue); literal || !repeatable(k.Expression) || k.WithFill != nil || k.Collate != nil {
			return nil, "order by repeatable expressions with explicit column names"
		}
		k.Expression = cloneExpr(k.Expression)
		order = append(order, k)
	}
	return order, ""
}

// keepRows filters the rows of s on the window function f, in a QUALIFY
// clause or in an outer query for a target without one.
func keepRows(s *ast.SelectStatement, f *ast.FunctionCall, filter ast.Expression, to keywords.SQLDialect) string {
	q := qualifyQuery{from: dClickHouse, visible: s.Columns}
	if lowerQualify(dClickHouse, to) {
		s.Qualify = filter
		if hint := q.wrap(s); hint != "" {
			s.Qualify = nil
			return hint
		}
		return ""
	}
	if to != dSnowflake && to != dBigQuery && to != dRedshift && to != dClickHouse {
		return "use ROW_NUMBER in a subquery"
	}
	q.aliases = make(map[string]bool)
	if !q.expandAliases(f) {
		return "compute the window keys in a subquery first"
	}
	// Redshift requires an alias when QUALIFY immediately follows a relation.
	// https://docs.aws.amazon.com/redshift/latest/dg/r_QUALIFY_clause.html
	if to == dRedshift && s.Where == nil && len(s.GroupBy) == 0 && s.Having == nil && len(s.Joins) == 0 && len(s.From) > 0 {
		r := &s.From[len(s.From)-1]
		if r.Alias == "" {
			parts, n := r.NameDots().Parts(r.Name, r.NameQuote)
			if r.Name == "" || n > len(parts) {
				return "alias the relation before QUALIFY"
			}
			r.Alias, r.AliasQuote = parts[n-1], r.NameQuote&columnQuoteMask
		}
	}
	s.Qualify = filter
	return ""
}
