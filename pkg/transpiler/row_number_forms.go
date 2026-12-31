// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"math"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func translateLimitBy(stmt ast.Statement, to keywords.SQLDialect, index int, refused *refusals) {
	ast.Inspect(stmt, func(n ast.Node) bool {
		s, ok := n.(*ast.SelectStatement)
		if !ok || s.Extras == nil || s.Extras.LimitBy == nil {
			return true
		}
		limit := s.Extras.LimitBy
		s.Extras.LimitBy = nil
		if hint := limitByWindow(s, limit, to); hint != "" {
			refused.add(index, &UnsupportedConstructError{Construct: "ClickHouse LIMIT BY", Pos: s.Pos, Target: to, Hint: hint})
		}
		return true
	})
}

// LIMIT BY takes a slice of each group in the statement's sort order.
// DISTINCT and an existing QUALIFY would have to run before this window.
// https://clickhouse.com/docs/sql-reference/statements/select/limit-by
// https://clickhouse.com/docs/sql-reference/statements/select/distinct
func limitByWindow(s *ast.SelectStatement, limit *ast.LimitByClause, to keywords.SQLDialect) string {
	if s.Distinct || s.Qualify != nil || len(limit.Exprs) == 0 {
		return "put DISTINCT or QUALIFY in a subquery before LIMIT BY"
	}
	count, ok := decimalInt(limit.Count)
	offset, valid := int64(0), true
	if limit.Offset != nil {
		offset, valid = decimalInt(limit.Offset)
	}
	if !ok || !valid || offset > math.MaxInt64-count {
		return "use a nonnegative literal count and offset within the signed integer range"
	}
	w := &ast.WindowSpec{PartitionBy: limit.Exprs}
	for _, k := range s.OrderBy {
		if _, literal := k.Expression.(*ast.LiteralValue); literal || !repeatable(k.Expression) || k.WithFill != nil || k.Collate != nil {
			return "order by repeatable expressions with explicit column names"
		}
		k.Expression = cloneExpr(k.Expression)
		w.OrderBy = append(w.OrderBy, k)
	}
	// A partition key is constant within the partition. This leaves the
	// choice arbitrary and supplies the ordering required by both engines.
	// https://learn.microsoft.com/en-us/sql/t-sql/functions/row-number-transact-sql
	// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/ROW_NUMBER.html
	if len(w.OrderBy) == 0 {
		for _, e := range w.PartitionBy {
			if !repeatable(e) {
				return "use repeatable partition keys"
			}
			w.OrderBy = append(w.OrderBy, ast.OrderByExpression{Expression: cloneExpr(e), Ascending: true})
		}
	}
	f := call("ROW_NUMBER")
	f.Over = w
	filter := rowBinary(f, "<=", rowInt(count))
	if offset != 0 && count != 0 {
		filter = &ast.BetweenExpression{Expr: f, Lower: rowInt(offset + 1), Upper: rowInt(offset + count)}
	}
	q := qualifyQuery{from: dClickHouse, visible: s.Columns}
	if lowerQualify(dClickHouse, to) {
		s.Qualify = filter
		if hint := q.wrap(s); hint != "" {
			s.Qualify = nil
			return hint
		}
		return ""
	}
	if to != dSnowflake && to != dBigQuery && to != dRedshift {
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

func hasLimitBy(sql string) bool {
	start := indexFold(sql, "limit")
	return start >= 0 && containsFold(sql[start+5:], "by")
}
