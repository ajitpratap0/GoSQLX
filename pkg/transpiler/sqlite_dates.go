// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strconv"
	"strings"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func sqliteDateNeeded(sql string) bool {
	for i := 0; i+4 < len(sql); i++ {
		if hasPrefixFold(sql[i:], "current_timestamp") {
			return true
		}
		if !hasPrefixFold(sql[i:], "date") && !hasPrefixFold(sql[i:], "time") {
			continue
		}
		switch sql[i+4] {
		case '(', ' ', '\r', '\n', '\t', '\f', '/', '-', '"', '`', ']':
			return true
		}
	}
	return false
}

func castAs(x ast.Expression, typ string) ast.Expression {
	return &ast.CastExpression{Expr: x, Type: typ}
}

func extract(field string, x ast.Expression) ast.Expression {
	return &ast.ExtractExpression{Field: field, Source: x}
}

// Keep the operands until the parent subtraction consumes them. The walk
// visits children first and reports any unmatched calls at the end.
type julianDays map[*ast.FunctionCall]ast.Expression

// SQLite applies modifiers from left to right. Its clock reads UTC.
// https://www.sqlite.org/lang_datefunc.html
func (pending *julianDays) translate(f *ast.FunctionCall, name string, to keywords.SQLDialect) (ast.Expression, error) {
	a := f.Arguments
	if name == "CURRENT_TIMESTAMP" && len(a) == 0 {
		return utcTimestamp(to), nil
	}
	if name == "STRFTIME" {
		if len(a) == 0 {
			return nil, dateFormatError(f, to, "supply a literal format")
		}
		pattern, _ := stringLiteral(a[0])
		if pattern != "%s" {
			if len(a) > 2 {
				return nil, modifierError(f, a[2], to)
			}
			if to == dBigQuery {
				return nil, dateFormatError(f, to, "choose a BigQuery date format")
			}
			return translateDateFormat(f, name, dSQLite, to)
		}
		a = a[1:]
	}
	if len(a) == 0 {
		return nil, dateFormatError(f, to, "supply a date or 'now'")
	}
	now := isString(a[0], "now") && len(a) == 1
	x, err := sqliteValue(f, a, to)
	if err != nil {
		return nil, err
	}
	switch name {
	case "DATE":
		if to == dOracle {
			return call("TRUNC", x), nil
		}
		if to == dClickHouse {
			// A cast to Date fails for NULL.
			return call("toDate", x), nil
		}
		return castAs(x, "DATE"), nil
	case "TIME":
		switch to {
		case dOracle:
			// Oracle has no separate TIME type.
			// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/TO_CHAR-datetime.html
			return call("TO_CHAR", x, stringLiteralOf("HH24:MI:SS")), nil
		case dClickHouse:
			// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#formatDateTime
			return call("formatDateTime", x, stringLiteralOf("%H:%i:%S")), nil
		}
		if c, ok := x.(*ast.CastExpression); ok && to == dPostgres && c.Type == "DATE" {
			c.Type = "TIMESTAMP" // PostgreSQL has no cast from DATE to TIME
		}
		return castAs(x, "TIME"), nil
	case "UNIXEPOCH", "STRFTIME":
		if to == dOracle && !now && !repeatable(x) {
			return nil, dateFormatError(f, to, "supply a repeatable timestamp for the day and time fields")
		}
		return epochSeconds(x, now, to), nil
	case "JULIANDAY":
		if *pending == nil {
			*pending = make(julianDays)
		}
		(*pending)[f] = x
		return f, nil
	default:
		return x, nil
	}
}

func modifierError(f *ast.FunctionCall, e ast.Expression, to keywords.SQLDialect) *UnsupportedConstructError {
	m, ok := stringLiteral(e)
	if !ok {
		m = "nonliteral"
	}
	err := dateFormatError(f, to, "use an unambiguous UTC shift or the start of a calendar period")
	err.Construct += " modifier " + m
	return err
}

func sqliteValue(f *ast.FunctionCall, a []ast.Expression, to keywords.SQLDialect) (ast.Expression, error) {
	x, mods := a[0], a[1:]
	if len(mods) > 0 && isString(mods[0], "unixepoch") {
		x = fromEpoch(x, to)
		if x == nil {
			return nil, modifierError(f, mods[0], to)
		}
		mods = mods[1:]
	} else if x = sqliteInput(x, to); x == nil {
		return nil, dateFormatError(f, to, "use 'now', a date column or an ISO date or timestamp literal")
	}
	first := false
	for _, m := range mods {
		text, _ := stringLiteral(m)
		text = strings.ToLower(text)
		var err error
		switch text {
		case "start of year", "start of month", "start of day":
			unit := strings.TrimPrefix(text, "start of ")
			first = first || unit != "day"
			x, err = truncDate(x, unit, to)
		default:
			count, word, _ := strings.Cut(text, " ")
			n, parseErr := strconv.ParseInt(count, 10, 32)
			if parseErr != nil {
				return nil, modifierError(f, m, to)
			}
			unit := strings.ToUpper(strings.TrimSuffix(word, "s"))
			switch unit {
			case "YEAR", "MONTH":
				// SQLite rolls a missing day into the next month.
				// https://www.sqlite.org/lang_datefunc.html#modifiers
				if !first {
					return nil, modifierError(f, m, to)
				}
			case "DAY", "HOUR", "MINUTE", "SECOND":
				first = first && n == 0
			default:
				return nil, modifierError(f, m, to)
			}
			if n < 0 {
				n = -n
			}
			if to == dSQLServer && unit != "DAY" && unit != "MONTH" && unit != "YEAR" {
				x = castAs(x, "DATETIME2")
			}
			shift := dateShift{base: x, amount: numberLiteral(int(n)), unit: unit, subtract: count[0] == '-', firstOfMonth: first, construct: f.Name + " " + text, pos: f.Pos}
			x, err = shift.write(to)
		}
		if err != nil {
			return nil, modifierError(f, m, to)
		}
	}
	return x, nil
}

func truncDate(x ast.Expression, unit string, to keywords.SQLDialect) (ast.Expression, error) {
	return writeDateTrunc(call("DATE_TRUNC", stringLiteralOf(unit), x), to)
}

func sqliteInput(x ast.Expression, to keywords.SQLDialect) ast.Expression {
	if isString(x, "now") {
		return utcTimestamp(to)
	}
	s, ok := stringLiteral(x)
	if !ok {
		if numberExpression(x) {
			return nil
		}
		return x
	}
	layout, typ := "2006-01-02", "DATE"
	switch len(s) {
	case 10:
	case 16, 19:
		layout += " 15:04"
		if len(s) == 19 {
			layout += ":05"
		}
		typ = "TIMESTAMP"
		switch to {
		case dMySQL, dMariaDB:
			typ = "DATETIME"
		case dSQLServer:
			typ = "DATETIME2"
		case dClickHouse:
			typ = "DateTime"
		}
	default:
		return nil
	}
	if parsed, err := time.Parse(layout, s); err != nil || parsed.Format(layout) != s {
		return nil
	}
	return castAs(x, typ)
}

// SQL Server DATEADD takes an int on versions before 2025. Refuse a
// Unix timestamp instead of overflowing on dates after January 2038.
// https://learn.microsoft.com/en-us/sql/t-sql/functions/dateadd-transact-sql
func fromEpoch(x ast.Expression, to keywords.SQLDialect) ast.Expression {
	switch to {
	case dPostgres:
		// https://www.postgresql.org/docs/current/functions-datetime.html
		return &ast.AtTimeZoneExpression{Expr: call("TO_TIMESTAMP", x), Zone: stringLiteralOf("UTC")}
	case dSnowflake:
		// https://docs.snowflake.com/en/sql-reference/functions/to_timestamp
		return call("TO_TIMESTAMP_NTZ", x)
	case dRedshift:
		// https://docs.aws.amazon.com/redshift/latest/dg/r_Dateparts_for_datetime_functions.html
		return opExpr(&ast.TypedLiteral{TypeName: "TIMESTAMP", Value: "epoch"}, "+", opExpr(x, "*", &ast.IntervalExpression{Value: "1 second"}))
	case dClickHouse:
		// https://clickhouse.com/docs/sql-reference/functions/type-conversion-functions#toDateTime
		// toDateTime stops at 1970. toDateTime64 reads negative counts.
		return call("toDateTime64", x, numberLiteral(0), stringLiteralOf("UTC"))
	}
	return nil
}

func epochSeconds(x ast.Expression, now bool, to keywords.SQLDialect) ast.Expression {
	switch to {
	case dPostgres, dRedshift:
		// https://www.postgresql.org/docs/current/functions-datetime.html#FUNCTIONS-DATETIME-EXTRACT
		// https://docs.aws.amazon.com/redshift/latest/dg/r_EXTRACT_function.html
		return castAs(call("FLOOR", extract("EPOCH", x)), "BIGINT")
	case dMySQL, dMariaDB:
		// UNIX_TIMESTAMP with an argument interprets it in the session zone.
		// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_unix-timestamp
		// https://mariadb.com/kb/en/unix_timestamp/
		if now {
			return call("UNIX_TIMESTAMP")
		}
		return call("TIMESTAMPDIFF", &ast.Identifier{Name: "SECOND"}, stringLiteralOf("1970-01-01"), x)
	case dSQLServer:
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/datediff-big-transact-sql
		return call("DATEDIFF_BIG", &ast.Identifier{Name: "second"}, stringLiteralOf("19700101"), x)
	case dSnowflake:
		// https://docs.snowflake.com/en/sql-reference/functions/date_part
		return call("DATE_PART", &ast.Identifier{Name: "epoch_second"}, x)
	case dOracle:
		// Subtract midnights before multiplying to avoid rounding a fraction of a day.
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Data-Types.html
		days := opExpr(call("TRUNC", x), "-", call("TO_DATE", stringLiteralOf("1970-01-01"), stringLiteralOf("YYYY-MM-DD")))
		return call("FLOOR", opExpr(opExpr(paren(days), "*", numberLiteral(86400)), "+", oracleSeconds(x)))
	case dClickHouse:
		// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#toUnixTimestamp
		if now {
			return call("toUnixTimestamp", call("now"))
		}
		return call("toUnixTimestamp", x, stringLiteralOf("UTC"))
	default:
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/timestamp_functions#unix_seconds
		return call("UNIX_SECONDS", castAs(x, "TIMESTAMP"))
	}
}

// SSSSS counts seconds since midnight. Appending FF3 gives milliseconds
// as digits without a session dependent decimal separator.
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Format-Models.html
func oracleSeconds(x ast.Expression) ast.Expression {
	copyX, _ := cloneExpression(x)
	return opExpr(call("TO_NUMBER", call("TO_CHAR", castAs(copyX, "TIMESTAMP"), stringLiteralOf("SSSSSFF3"))), "/", numberLiteral(1000))
}

func (pending julianDays) difference(b *ast.BinaryExpression, to keywords.SQLDialect) (ast.Expression, error) {
	l, _ := withoutParens(b.Left).(*ast.FunctionCall)
	r, _ := withoutParens(b.Right).(*ast.FunctionCall)
	x, y := pending[l], pending[r]
	if x == nil || y == nil {
		return nil, nil
	}
	delete(pending, l)
	delete(pending, r)
	var seconds ast.Expression
	switch to {
	case dPostgres:
		// https://www.postgresql.org/docs/current/functions-datetime.html
		seconds = extract("EPOCH", opExpr(castAs(x, "TIMESTAMP"), "-", castAs(y, "TIMESTAMP")))
	case dOracle:
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Data-Types.html
		if !repeatable(x) || !repeatable(y) {
			return nil, dateFormatError(l, to, "supply repeatable timestamps for the day and time fields")
		}
		days := opExpr(call("TRUNC", x), "-", call("TRUNC", y))
		seconds = paren(opExpr(opExpr(paren(days), "*", numberLiteral(86400)), "+", paren(opExpr(oracleSeconds(x), "-", oracleSeconds(y)))))
	default:
		// Measure fractions before dividing. Counting second boundaries
		// would turn a millisecond across midnight into a full second.
		// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_timestampdiff
		// https://mariadb.com/kb/en/timestampdiff/
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/datediff-big-transact-sql
		// https://docs.snowflake.com/en/sql-reference/functions/datediff
		// https://docs.aws.amazon.com/redshift/latest/dg/r_DATEDIFF_function.html
		// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#dateDiff
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/timestamp_functions#timestamp_diff
		unit := &ast.Identifier{Name: "microsecond"}
		var micros ast.Expression
		switch to {
		case dMySQL, dMariaDB:
			micros = call("TIMESTAMPDIFF", unit, y, x)
		case dSQLServer:
			micros = call("DATEDIFF_BIG", unit, y, x)
		case dClickHouse:
			micros = call("dateDiff", stringLiteralOf("microsecond"), y, x)
		case dBigQuery:
			micros = call("TIMESTAMP_DIFF", castAs(x, "TIMESTAMP"), castAs(y, "TIMESTAMP"), unit)
		default:
			micros = call("DATEDIFF", unit, y, x)
		}
		seconds = opExpr(micros, "/", &ast.LiteralValue{Type: "float", Value: "1000000.0"})
	}
	return paren(opExpr(seconds, "/", &ast.LiteralValue{Type: "float", Value: "86400.0"})), nil
}
