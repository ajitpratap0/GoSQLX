// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// SQL Server requires a grouping expression containing a column. Oracle
// reads an integer as a constant by default. Leave grouping extensions and
// unsafe keys for positionRefusal, which also covers positions inside sets.
// https://learn.microsoft.com/en-us/sql/t-sql/queries/select-group-by-transact-sql
// https://docs.oracle.com/en/database/oracle/oracle-database/23/refrn/GROUP_BY_POSITION_ENABLED.html
// https://www.postgresql.org/docs/current/sql-select.html#SQL-GROUPBY
func (q *queryForms) groupPositions(s *ast.SelectStatement) {
	if s.Extras != nil && !s.Extras.GroupByModifiers.IsZero() {
		return
	}
	out := s.GroupBy[:0]
	for _, key := range s.GroupBy {
		if lit, ok := key.(*ast.LiteralValue); ok && lit.Type == "int" {
			if e, _, ok := resolveSelectItem(key, s.Columns); ok && q.groupable(e) {
				// Dropping the last key would give an aggregate a row on empty input.
				if constantGroupKey(e, dSQLServer) {
					continue
				}
				if copy, ok := cloneExpression(e); ok {
					key = copy
				}
			}
		}
		out = append(out, key)
	}
	if len(out) > 0 {
		s.GroupBy = out
	}
}

func (q *queryForms) groupable(e ast.Expression) bool {
	if hasAggregate(e) {
		return false
	}
	if repeatable(e) {
		return true
	}
	// PostgreSQL and Oracle both format the year and month with YYYY-MM.
	// https://www.postgresql.org/docs/current/functions-formatting.html
	// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Format-Models.html
	f, ok := withoutParens(e).(*ast.FunctionCall)
	if !ok || q.from != dPostgres || q.to != dOracle || f.NameQuote != 0 || !strings.EqualFold(f.Name, "TO_CHAR") ||
		len(f.Arguments) != 2 || f.Filter != nil || len(f.OrderBy) != 0 || !repeatable(f.Arguments[0]) {
		return false
	}
	mask, ok := stringLiteral(f.Arguments[1])
	return ok && mask == "YYYY-MM"
}
