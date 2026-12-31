// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"math"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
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

// Oracle assigns ROWNUM after the other WHERE predicates and before sorting.
// An upper bound of zero removes every row, including the first one.
// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/ROWNUM-Pseudocolumn.html
func takeRownumBounds(s *ast.SelectStatement) (int64, bool) {
	terms := splitAnd(s.Where, nil)
	keep := terms[:0]
	var count int64
	found := false
	for _, term := range terms {
		if n, ok := rownumBound(term); ok {
			if !found || n < count {
				count = n
			}
			found = true
		} else {
			keep = append(keep, term)
		}
	}
	if found {
		if count < 1 {
			keep = append(keep, rowBinary(rowInt(1), "=", rowInt(0)))
		}
		s.Where = joinAnd(keep)
	}
	return count, found
}

func translateRownum(stmt ast.Statement, to keywords.SQLDialect, index int, refused *refusals) {
	if s, ok := stmt.(*ast.SelectStatement); ok {
		translateOraclePage(s)
	}
	projected := map[ast.Expression]bool{}
	ast.Inspect(stmt, func(n ast.Node) bool {
		s, ok := n.(*ast.SelectStatement)
		if !ok || !rownumLimitable(s) {
			return true
		}
		hasProjection := false
		for _, col := range s.Columns {
			ast.Inspect(col, func(child ast.Node) bool {
				if _, nested := child.(*ast.SelectStatement); nested {
					return false
				}
				if id, ok := child.(*ast.Identifier); ok && isRownum(id) {
					projected[id] = true
					hasProjection = true
				}
				return true
			})
		}
		bounded := s == stmt && rownumToFetch(s)
		if (bounded || hasProjection) && (to == dBigQuery || to == dRedshift) {
			w := hazardWalk{from: dOracle, to: to}
			w.dropDual(s)
			for _, err := range w.found {
				refused.add(index, err)
			}
		}
		if bounded && s.Fetch != nil && (to == dBigQuery || to == dRedshift) {
			// These targets spell the count as LIMIT.
			// https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/query-syntax#limit_and_offset_clause
			// https://docs.aws.amazon.com/redshift/latest/dg/r_ORDER_BY_clause.html
			limit := int(*s.Fetch.FetchValue)
			s.Limit, s.Fetch = &limit, nil
		}
		return true
	})
	_ = rules.RewriteExpressions(stmt, func(e ast.Expression) (ast.Expression, error) {
		if !isRownum(e) {
			return nil, nil
		}
		if !projected[e] {
			if !hazardKnown(to) {
				refused.add(index, &UnsupportedConstructError{Construct: hzRownum.name, Pos: e.(*ast.Identifier).Pos, Target: to, Hint: hzRownum.hint})
			}
			return nil, nil
		}
		f := call("ROW_NUMBER")
		f.Over = &ast.WindowSpec{}
		// Snowflake requires an ordering key. SQL Server gets its constant
		// subquery from adaptWindowOrder in target_statements.go.
		// https://docs.snowflake.com/en/sql-reference/functions/row_number
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/row-number-transact-sql
		if to == dSnowflake {
			f.Over.OrderBy = []ast.OrderByExpression{{Expression: &ast.LiteralValue{Type: "null"}, Ascending: true}}
		}
		return f, nil
	})
}

// In the classic page query, the middle block numbers the ordered result.
// Carry the sort keys into the window so the result does not depend on an
// engine preserving a derived table's order. Both bounds then filter the
// same row numbers, even if the sort has ties.
// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/ROWNUM-Pseudocolumn.html
// https://mariadb.com/docs/general-resources/community/community/faq/developer-questions/why-is-order-by-in-a-from-subquery-ignored
func translateOraclePage(outer *ast.SelectStatement) {
	if len(outer.From) != 1 || len(outer.Joins) != 0 || outer.Where == nil || len(outer.Columns) != 1 || !isStarItem(outer.Columns[0]) {
		return
	}
	ref := &outer.From[0]
	mid := ref.Subquery
	if mid == nil || len(mid.Columns) != 2 || !isStarItem(mid.Columns[0]) || len(mid.From) != 1 || len(mid.Joins) != 0 || mid.With != nil {
		return
	}
	alias, ok := mid.Columns[1].(*ast.AliasedExpression)
	if !ok || !isRownum(alias.Expr) {
		return
	}
	upper, ok := rownumBound(mid.Where)
	if !ok {
		return
	}
	lower, ok := withoutParens(outer.Where).(*ast.BinaryExpression)
	if !ok || lower.Not || lower.Operator != ">" && lower.Operator != ">=" {
		return
	}
	id, ok := lower.Left.(*ast.Identifier)
	if !ok || !strings.EqualFold(id.Name, alias.Alias) {
		return
	}
	if _, ok := decimalInt(lower.Right); !ok {
		return
	}
	inner := mid.From[0].Subquery
	if inner == nil || len(inner.OrderBy) == 0 || inner.Limit != nil || inner.Fetch != nil || inner.Offset != nil || inner.For != nil || hasTrailingExtras(inner.Extras) {
		return
	}
	// Check the middle block separately from its ordered source.
	shape := *mid
	shape.From = nil
	if !rownumLimitable(&shape) {
		return
	}
	keys := make([]ast.OrderByExpression, 0, len(inner.OrderBy))
	q := qualifyQuery{from: dOracle, visible: inner.Columns}
	for _, key := range inner.OrderBy {
		name := q.lookup(key.Expression, inner.Columns)
		if name == nil {
			column, ok := key.Expression.(*ast.Identifier)
			if !ok || len(inner.Columns) != 1 || !isStarItem(inner.Columns[0]) {
				return
			}
			name = columnName(column)
		}
		key.Expression = name
		keys = append(keys, key)
	}
	f := call("ROW_NUMBER")
	f.Over = &ast.WindowSpec{OrderBy: keys}
	alias.Expr = f
	inner.OrderBy = nil
	mid.Where = nil
	if ref.Alias == "" {
		ref.Alias = "numbered"
	}
	upperName := *id
	outer.Where = rowBinary(outer.Where, "AND", rowBinary(&upperName, "<=", rowInt(upper)))
}
