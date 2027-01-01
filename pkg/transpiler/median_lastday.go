// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// translateMedian writes MEDIAN(x) for PostgreSQL, and refuses it for the
// other targets that lack it. MySQL, MariaDB and SQL Server are refused by
// target_gaps.go and target_calls_sqlserver.go.
//
// Oracle:     MEDIAN(x)
// PostgreSQL: PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY x)
//
//	https://www.postgresql.org/docs/current/functions-aggregate.html#FUNCTIONS-ORDEREDSET-TABLE
//	https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/MEDIAN.html
func translateMedian(f *ast.FunctionCall, from, to keywords.SQLDialect) (ast.Expression, error) {
	switch {
	case to == dPostgres:
		if len(f.Arguments) != 1 {
			return nil, dateFormatError(f, to, "MEDIAN takes one argument")
		}
		if f.Over != nil || f.Distinct || len(f.OrderBy)+len(f.WithinGroup)+len(f.Parameters) > 0 {
			return nil, dateFormatError(f, to, "PERCENTILE_CONT takes no OVER and no DISTINCT: compute the medians in a subquery with GROUP BY and join it")
		}
		f.Name = "PERCENTILE_CONT"
		f.WithinGroup = []ast.OrderByExpression{{Expression: f.Arguments[0], Ascending: true}}
		f.Arguments = []ast.Expression{&ast.LiteralValue{Type: "float", Value: "0.5"}}
	case to == dSQLite:
		return nil, dateFormatError(f, to, "number the rows with ROW_NUMBER() and average the middle ones")
	case to == dBigQuery:
		return nil, dateFormatError(f, to, "use PERCENTILE_CONT(x, 0.5) OVER () and select distinct rows")
	case to == dSQLServer && from == dRedshift:
		return nil, dateFormatError(f, to, hintMedian)
	}
	return f, nil
}

// lastDay writes LAST_DAY(d), the date of the last day of the month of d.
//
// MySQL:      LAST_DAY(d)
// PostgreSQL: CAST(DATE_TRUNC('month', d) + INTERVAL '1 month' - INTERVAL '1 day' AS DATE)
//
//	https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_last-day
//	https://docs.snowflake.com/en/sql-reference/functions/last_day
//	https://docs.aws.amazon.com/redshift/latest/dg/r_LAST_DAY.html
//	https://www.sqlite.org/lang_datefunc.html
//	https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/LAST_DAY.html
func lastDay(f *ast.FunctionCall, to keywords.SQLDialect) (ast.Expression, error) {
	a := f.Arguments
	if to == dSnowflake {
		return f, nil
	}
	if len(a) == 2 && monthWord(a[1]) {
		a = a[:1]
		f.Arguments = a
	}
	if len(a) != 1 {
		return nil, dateFormatError(f, to, "only the last day of a month is translated")
	}
	switch to {
	case dPostgres:
		month := call("DATE_TRUNC", stringLiteralOf("month"), fieldSource(a[0], to))
		next := opExpr(month, "+", &ast.IntervalExpression{Value: "1 month"})
		return castAs(opExpr(next, "-", &ast.IntervalExpression{Value: "1 day"}), "DATE"), nil
	case dSQLite:
		return call("DATE", a[0], stringLiteralOf("start of month"), stringLiteralOf("+1 month"), stringLiteralOf("-1 day")), nil
	case dSQLServer:
		return call("EOMONTH", a[0]), nil
	case dOracle:
		// Oracle keeps the time of day.
		return call("TRUNC", call("LAST_DAY", fieldSource(a[0], to))), nil
	case dBigQuery, dClickHouse:
		a[0] = fieldSource(a[0], to) // they take no text
	}
	return f, nil
}

// monthWord reports the date part MONTH, which is Snowflake's default.
func monthWord(e ast.Expression) bool {
	if s, ok := stringLiteral(e); ok {
		return strings.EqualFold(s, "month")
	}
	id, ok := e.(*ast.Identifier)
	return ok && id.Table == "" && strings.EqualFold(id.Name, "month")
}
