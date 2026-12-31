// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// utcClock returns the current UTC time for a source whose own function has at
// least microseconds. utcTimestamp has the milliseconds of GETUTCDATE.
func utcClock(to keywords.SQLDialect) ast.Expression {
	switch to {
	case dSQLServer:
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/sysutcdatetime-transact-sql
		return call("SYSUTCDATETIME")
	case dMySQL, dMariaDB:
		return call("UTC_TIMESTAMP", numberLiteral(6))
	case dClickHouse:
		return call("now64", numberLiteral(6), stringLiteralOf("UTC"))
	case dSnowflake:
		// https://docs.snowflake.com/en/sql-reference/functions/convert_timezone
		return &ast.CastExpression{Expr: call("CONVERT_TIMEZONE", stringLiteralOf("UTC"), currentTimestamp(to)), Type: "TIMESTAMP_NTZ"}
	case dBigQuery:
		// The default time zone is UTC.
		// https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/datetime_functions#current_datetime
		return call("CURRENT_DATETIME")
	}
	return utcTimestamp(to)
}

// mysqlUTC translates UTC_TIMESTAMP, UTC_DATE and UTC_TIME, or returns nil for
// a time of day the target has no type for.
// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_utc-date
func mysqlUTC(name string, to keywords.SQLDialect) ast.Expression {
	if name == "UTC_TIMESTAMP" {
		return utcClock(to)
	}
	typ := strings.TrimPrefix(name, "UTC_")
	switch to {
	case dSQLite:
		// https://www.sqlite.org/lang_datefunc.html
		return &ast.Identifier{Name: "CURRENT_" + typ}
	case dBigQuery:
		return call("CURRENT_" + typ)
	case dOracle:
		if typ == "DATE" {
			return call("TRUNC", utcClock(to))
		}
		return nil
	case dClickHouse, dRedshift:
		if typ == "TIME" {
			return nil
		}
	}
	return &ast.CastExpression{Expr: utcClock(to), Type: typ}
}

// bareUTCWord returns the name of a MySQL UTC function written without
// parentheses. The three names are reserved words there.
func bareUTCWord(e ast.Expression) string {
	id, ok := e.(*ast.Identifier)
	if !ok || len(id.Name) < len("UTC_DATE") || id.Name[3] != '_' {
		return ""
	}
	for _, name := range [...]string{"UTC_TIMESTAMP", "UTC_DATE", "UTC_TIME"} {
		if bareDateWord(id, name) {
			return name
		}
	}
	return ""
}

func noTimeOfDay(name string, to keywords.SQLDialect, e ast.Expression) error {
	err := &UnsupportedConstructError{Construct: name, Target: to, Hint: "specify how to represent a time without a date"}
	switch x := e.(type) {
	case *ast.FunctionCall:
		err.Construct, err.Pos = name+"()", x.Pos
	case *ast.Identifier:
		err.Pos = x.Pos
	}
	return err
}

// systemClock reports the argument of SYS_EXTRACT_UTC that is the current time.
// SYSTIMESTAMP may already have the target's spelling (currentTimestamp).
func systemClock(e ast.Expression) bool {
	if f, ok := withoutParens(e).(*ast.FunctionCall); ok {
		return f.NameQuote == 0 && len(f.Arguments) == 0 && strings.EqualFold(f.Name, "SYSDATETIMEOFFSET")
	}
	return bareDateWord(e, "SYSTIMESTAMP") || bareDateWord(e, "CURRENT_TIMESTAMP")
}

// translateZone translates the current UTC time and refuses the conversions
// between time zones: the zone names and the sign of an offset differ.
func translateZone(f *ast.FunctionCall, name string, from, to keywords.SQLDialect) (ast.Expression, error) {
	if mysqlFamily(from) && mysqlFamily(to) {
		return f, nil
	}
	switch name {
	case "UTC_TIMESTAMP", "UTC_DATE", "UTC_TIME":
		if out := mysqlUTC(name, to); out != nil {
			return out, nil
		}
		return nil, noTimeOfDay(name, to, f)
	case "SYS_EXTRACT_UTC":
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SYS_EXTRACT_UTC.html
		if len(f.Arguments) == 1 && systemClock(f.Arguments[0]) {
			return utcClock(to), nil
		}
		return nil, dateFormatError(f, to, "convert the value to UTC with the target's time zone functions")
	}
	return nil, dateFormatError(f, to, "use the target's time zone functions, such as AT TIME ZONE; zone names and offset signs differ")
}

// nowWithPrecision reports a source that may have NOW(3) or, for ClickHouse,
// CURRENT_TIMESTAMP(3).
func nowWithPrecision(sql string, to keywords.SQLDialect) bool {
	for i := 3; i+2 < len(sql); i++ {
		if sql[i] == '(' && (hasPrefixFold(sql[i-3:], "now") || to == dClickHouse && hasPrefixFold(sql[i-3:], "amp")) {
			for i++; i < len(sql) && isSpaceByte(sql[i]); i++ {
			}
			if i < len(sql) && sql[i] >= '0' && sql[i] <= '9' {
				return true
			}
		}
	}
	return false
}

// translateNow translates NOW(3). NOW takes no precision elsewhere.
func translateNow(f *ast.FunctionCall, to keywords.SQLDialect) (ast.Expression, error) {
	switch to {
	case dMySQL, dMariaDB, dGeneric:
		return f, nil
	case dClickHouse:
		// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#now64
		return call("now64", f.Arguments[0]), nil
	case dPostgres, dOracle, dSnowflake:
		return call("CURRENT_TIMESTAMP", f.Arguments[0]), nil
	case dSQLServer:
		// NOW() is GETDATE(), which has no more than milliseconds.
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/sysdatetime-transact-sql
		if n, ok := decimalInt(f.Arguments[0]); ok && n <= 6 {
			return &ast.CastExpression{Expr: call("SYSDATETIME"), Type: "DATETIME2(" + strconv.FormatInt(n, 10) + ")"}, nil
		}
	}
	return nil, dateFormatError(f, to, "use NOW() and round the value to the precision you need")
}
