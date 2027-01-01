// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// SQLite returns padded text. SQL Server uses an unquoted field name.
// https://www.sqlite.org/lang_datefunc.html
// https://learn.microsoft.com/en-us/sql/t-sql/functions/datepart-transact-sql
// https://www.postgresql.org/docs/current/functions-datetime.html#FUNCTIONS-DATETIME-EXTRACT
func calendarField(unit string, x ast.Expression, to keywords.SQLDialect) ast.Expression {
	switch unit {
	case "DOW", "ISODOW", "ISOYEAR":
		return weekField(unit, x, to)
	}
	switch to {
	case dSQLite:
		var fmt string
		switch unit {
		case "YEAR":
			fmt = "%Y"
		case "MONTH":
			fmt = "%m"
		case "DAY":
			fmt = "%d"
		case "HOUR":
			fmt = "%H"
		case "MINUTE":
			fmt = "%M"
		case "SECOND":
			fmt = "%S"
		case "DOY":
			fmt = "%j"
		case "ISO_WEEK":
			fmt = "%V"
		case "QUARTER":
			month := calendarField("MONTH", x, to)
			// (month + 2) / 3 for the months 1 to 12. A later stage would make
			// a division exact, as it is in most sources.
			return paren(opExpr(paren(opExpr(paren(opExpr(month, "+", numberLiteral(2))), "*", numberLiteral(11))), ">>", numberLiteral(5)))
		default:
			return nil
		}
		return castAs(call("strftime", stringLiteralOf(fmt), x), "INTEGER")
	case dSQLServer:
		return call("DATEPART", &ast.Identifier{Name: strings.ToLower(unit)}, x)
	case dOracle:
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Format-Models.html
		var model string
		switch unit {
		case "QUARTER":
			model = "Q"
		case "ISO_WEEK":
			model = "IW"
		case "DOY":
			model = "DDD"
		}
		if model != "" {
			return call("TO_NUMBER", call("TO_CHAR", x, stringLiteralOf(model)))
		}
		// Oracle treats a DATE as having no time fields in EXTRACT.
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/EXTRACT-datetime.html
		if unit == "HOUR" || unit == "MINUTE" || unit == "SECOND" {
			x = castAs(x, "TIMESTAMP")
		}
	}
	// ISO week numbering uses Monday and the first Thursday of the year.
	// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_week
	// https://mariadb.com/kb/en/week/
	// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#toISOWeek
	// https://docs.snowflake.com/en/sql-reference/functions/year
	// https://docs.aws.amazon.com/redshift/latest/dg/r_DATE_PART_function.html
	// https://cloud.google.com/bigquery/docs/reference/standard-sql/date_functions#extract
	switch unit {
	case "DOY":
		switch to {
		case dMySQL, dMariaDB, dSnowflake:
			return call("DAYOFYEAR", x)
		case dClickHouse:
			return call("toDayOfYear", x)
		case dBigQuery:
			unit = "DAYOFYEAR"
		}
	case "ISO_WEEK":
		switch to {
		case dMySQL, dMariaDB:
			return call("WEEK", x, numberLiteral(3))
		case dSnowflake:
			return call("WEEKISO", x)
		case dClickHouse:
			return call("toISOWeek", x)
		case dBigQuery:
			unit = "ISOWEEK"
		case dRedshift:
			return call("DATE_PART", &ast.Identifier{Name: "week"}, x)
		default:
			unit = "WEEK"
		}
	case "QUARTER":
		if to == dClickHouse {
			return call("toQuarter", x)
		}
	}
	if unit == "SECOND" && (to == dPostgres || to == dOracle) {
		return call("FLOOR", extract(unit, x))
	}
	return extract(unit, x)
}

func unitWord(e ast.Expression) string {
	if id, ok := e.(*ast.Identifier); ok && id.Table == "" && !id.Quoted && id.QuoteStyle == 0 {
		return strings.ToUpper(id.Name)
	}
	word, _ := stringLiteral(e)
	return strings.ToUpper(word)
}

func datePartsCall(f *ast.FunctionCall, name string, from, to keywords.SQLDialect) (ast.Expression, error) {
	if to == dGeneric {
		return f, nil
	}
	a := f.Arguments
	switch name {
	case "DATEDIFF":
		if mysqlFamily(from) {
			if mysqlFamily(to) {
				return f, nil
			}
			if err := offsetText(f, to); err != nil {
				return nil, err
			}
			if len(a) == 2 {
				return boundaryDiff(f, "DAY", a[1], a[0], from, to)
			}
		} else if from == dSQLServer || from == dSnowflake || from == dRedshift || from == dClickHouse {
			if len(a) == 3 {
				unit := datePart(unitWord(a[0]), from)
				return boundaryDiff(f, unit, a[1], a[2], from, to)
			}
		} else {
			return f, nil
		}
		return nil, dateFormatError(f, to, "supply two dates and the source's unit without a time zone")
	case "DATEPART", "DATENAME":
		if from != dSQLServer {
			return f, nil
		}
		if len(a) == 2 {
			unit := serverField(unitWord(a[0]))
			// DATENAME spells month and weekday names in the session language.
			// https://learn.microsoft.com/en-us/sql/t-sql/functions/datename-transact-sql
			if unit != "" && !(name == "DATENAME" && unit == "MONTH") {
				out := calendarField(unit, a[1], to)
				if name == "DATENAME" {
					out = fieldText(out, to)
				}
				if out != nil {
					if name == "DATEPART" && to == dPostgres {
						// DATEPART is an integer, EXTRACT a numeric, which
						// changes a division.
						out = castAs(out, "INTEGER")
					}
					return out, nil
				}
			}
		}
		return nil, dateFormatError(f, to, "use a field independent of DATEFIRST and the session language")
	case "ADD_MONTHS":
		if from == dOracle {
			return oracleMonths(f, to)
		}
	}
	return f, nil
}

// DATEFIRST changes weekday and week, but it does not change ISO week.
// https://learn.microsoft.com/en-us/sql/t-sql/functions/datepart-transact-sql
func serverField(word string) string {
	switch word {
	case "DAYOFYEAR", "DY", "Y":
		return "DOY"
	case "ISO_WEEK", "ISOWK", "ISOWW":
		return "ISO_WEEK"
	case "DAY", "DD", "D":
		return "DAY"
	}
	switch unit := datePart(word, dSQLServer); unit {
	case "YEAR", "QUARTER", "MONTH", "HOUR", "MINUTE", "SECOND":
		return unit
	}
	return ""
}

func fieldText(x ast.Expression, to keywords.SQLDialect) ast.Expression {
	if x == nil {
		return nil
	}
	switch to {
	case dMySQL, dMariaDB:
		return castAs(x, "CHAR")
	case dOracle:
		return call("TO_CHAR", x)
	case dSQLite:
		return castAs(x, "TEXT")
	case dClickHouse:
		return call("toString", x)
	case dBigQuery:
		return castAs(x, "STRING")
	}
	return castAs(x, "VARCHAR(12)")
}

// PostgreSQL and Redshift number weeks by ISO 8601. MySQL's WEEK field
// follows default_week_format, and only some targets have a DOY field.
// https://www.postgresql.org/docs/current/functions-datetime.html#FUNCTIONS-DATETIME-EXTRACT
// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_extract
func translateExtract(x *ast.ExtractExpression, from, to keywords.SQLDialect) (ast.Expression, error) {
	unit := strings.ToUpper(x.Field)
	switch unit {
	case "WEEK":
		if from == dPostgres || from == dRedshift {
			unit = "ISO_WEEK"
		} else if mysqlFamily(from) && !mysqlFamily(to) {
			return nil, extractError(x, to, "use WEEK(d, 3) for ISO weeks")
		}
	case "DAYOFYEAR":
		unit = "DOY"
	case "DOW", "ISODOW", "ISOYEAR":
		if from == dPostgres || from == dRedshift && unit == "DOW" {
			if out := weekField(unit, x.Source, to); out != nil {
				return out, nil
			}
			return nil, extractError(x, to, "compute the field from a date")
		}
	case "CENTURY", "DECADE", "MILLENNIUM", "JULIAN", "MILLISECONDS", "MICROSECONDS", "TIMEZONE", "TIMEZONE_HOUR", "TIMEZONE_MINUTE":
		if from == dPostgres && to != dRedshift {
			return nil, extractError(x, to, "compute the field from the year, the seconds or the time zone")
		}
	}
	if to != dSQLite && unit != "ISO_WEEK" && unit != "DOY" || to == dPostgres || to == dRedshift || to == dSQLServer {
		return x, nil
	}
	if out := calendarField(unit, x.Source, to); out != nil {
		return out, nil
	}
	return nil, extractError(x, to, "use a calendar field supported by SQLite strftime")
}

func extractError(x *ast.ExtractExpression, to keywords.SQLDialect, hint string) *UnsupportedConstructError {
	return &UnsupportedConstructError{Construct: "EXTRACT(" + x.Field + " FROM ...)", Target: to, Pos: firstLocated([]ast.Expression{x.Source}), Hint: hint}
}

// ADD_MONTHS preserves the last day of a month even if the destination
// month has more days. A month or year truncation always gives day one.
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/ADD_MONTHS.html
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/ROUND-and-TRUNC-Date-Functions.html
func oracleMonths(f *ast.FunctionCall, to keywords.SQLDialect) (ast.Expression, error) {
	if len(f.Arguments) == 2 {
		base, count := f.Arguments[0], f.Arguments[1]
		if t, ok := withoutParens(base).(*ast.FunctionCall); ok && t.NameQuote == 0 && len(t.Arguments) == 2 {
			var unit string
			if strings.EqualFold(t.Name, "TRUNC") {
				model, _ := stringLiteral(t.Arguments[1])
				switch strings.ToUpper(model) {
				case "MM", "MON", "MONTH", "RM":
					unit = "month"
				case "Y", "YY", "YYY", "YYYY", "YEAR", "SYEAR", "SYYYY":
					unit = "year"
				}
				if unit != "" {
					var err error
					base, err = truncDate(t.Arguments[0], unit, to)
					if err != nil {
						return nil, dateFormatError(f, to, "use a repeatable date for the truncation")
					}
				}
			} else if t.Pos.Line == 0 && t.Name == "DATE_TRUNC" && isString(t.Arguments[0], "month") {
				unit = "month"
			}
			if unit != "" {
				return dateShift{base: base, unit: "MONTH", amount: count, firstOfMonth: true, typedBase: true, pos: f.Pos, construct: "ADD_MONTHS()"}.write(to)
			}
		}
	}
	return nil, dateFormatError(f, to, "truncate the date to a month or year to avoid Oracle's last-day rule")
}

// These engines count boundaries. MySQL DATEDIFF instead subtracts
// calendar dates in the opposite order and TIMESTAMPDIFF counts whole units.
// https://learn.microsoft.com/en-us/sql/t-sql/functions/datediff-transact-sql
// https://docs.snowflake.com/en/sql-reference/functions/datediff
// https://docs.aws.amazon.com/redshift/latest/dg/r_DATEDIFF_function.html
// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#dateDiff
// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_datediff
// https://mariadb.com/kb/en/datediff/
func boundaryDiff(f *ast.FunctionCall, unit string, a, b ast.Expression, from, to keywords.SQLDialect) (ast.Expression, error) {
	switch unit {
	case "YEAR", "QUARTER", "MONTH", "WEEK", "DAY", "HOUR", "MINUTE", "SECOND":
	default:
		return nil, dateFormatError(f, to, "use a supported literal calendar unit")
	}
	if unit == "WEEK" && (from == dSQLServer || to == dSQLServer) {
		err := dateFormatError(f, to, "SQL Server counts Sundays and the other default week starts on Monday")
		err.Construct = f.Name + "('week', ...)"
		return nil, err
	}
	word := strings.ToLower(unit)
	if to == dPostgres || to == dOracle {
		if isStringLiteral(a) {
			a = castAs(a, "TIMESTAMP")
		}
		if isStringLiteral(b) {
			b = castAs(b, "TIMESTAMP")
		}
	}
	switch to {
	case dClickHouse:
		// dateDiff takes no text.
		if isStringLiteral(a) {
			a = sqliteInput(a, to)
		}
		if isStringLiteral(b) {
			b = sqliteInput(b, to)
		}
		if a == nil || b == nil {
			return nil, dateFormatError(f, to, "write the date or timestamp as YYYY-MM-DD [HH:MM:SS]")
		}
		return call("dateDiff", stringLiteralOf(word), a, b), nil
	case dSQLServer, dSnowflake, dRedshift:
		name := "DATEDIFF"
		if from == dClickHouse && to == dSQLServer {
			name = f.Name
		}
		// A count of minutes or seconds can exceed the signed int range.
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/datediff-big-transact-sql
		if to == dSQLServer && (unit == "SECOND" || unit == "MINUTE") {
			name = "DATEDIFF_BIG"
		}
		return call(name, &ast.Identifier{Name: word}, a, b), nil
	case dSQLite:
		// https://www.sqlite.org/lang_datefunc.html
		if unit == "DAY" {
			jd := func(x ast.Expression) ast.Expression { return call("julianday", call("date", x)) }
			return castAs(opExpr(jd(b), "-", jd(a)), "INTEGER"), nil
		}
	case dBigQuery:
		return nil, dateFormatError(f, to, "specify whether the inputs are DATE, DATETIME or TIMESTAMP")
	}
	if unit == "DAY" {
		switch to {
		case dMySQL, dMariaDB:
			return call("DATEDIFF", b, a), nil
		case dOracle:
			return paren(opExpr(call("TRUNC", b), "-", call("TRUNC", a))), nil
		case dPostgres:
			if !mysqlFamily(from) {
				return paren(opExpr(castAs(b, "DATE"), "-", castAs(a, "DATE"))), nil
			}
		}
	}
	if unit == "YEAR" || unit == "QUARTER" || unit == "MONTH" {
		years := paren(opExpr(calendarField("YEAR", b, to), "-", calendarField("YEAR", a, to)))
		if unit == "YEAR" {
			return years, nil
		}
		first, ok1 := repeatCopy(a)
		last, ok2 := repeatCopy(b)
		if !ok1 || !ok2 {
			return nil, dateFormatError(f, to, "supply repeatable dates for the year and "+word+" fields")
		}
		scale := 12
		if unit == "QUARTER" {
			scale = 4
		}
		parts := paren(opExpr(calendarField(unit, last, to), "-", calendarField(unit, first, to)))
		return paren(opExpr(opExpr(numberLiteral(scale), "*", years), "+", parts)), nil
	}
	left, err1 := boundaryStart(b, word, to)
	right, err2 := boundaryStart(a, word, to)
	if err1 != nil || err2 != nil {
		return nil, dateFormatError(f, to, "use a repeatable date to truncate to "+word)
	}
	switch to {
	case dMySQL, dMariaDB:
		// Truncating both operands makes every remaining unit complete.
		// https://mariadb.com/kb/en/timestampdiff/
		return call("TIMESTAMPDIFF", &ast.Identifier{Name: unit}, right, left), nil
	case dOracle:
		// TRUNC returns DATE. The result is an integral number of units,
		// apart from the rounding of Oracle's fractional day.
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/TRUNC-date.html
		diff := paren(opExpr(left, "-", right))
		scale := 86400
		switch unit {
		case "WEEK":
			return paren(opExpr(diff, "/", numberLiteral(7))), nil
		case "HOUR":
			scale = 24
		case "MINUTE":
			scale = 1440
		}
		return call("ROUND", opExpr(diff, "*", numberLiteral(scale))), nil
	case dSQLite:
		epoch := func(x ast.Expression) ast.Expression { return call("strftime", stringLiteralOf("%s"), x) }
		scale := map[string]int{"WEEK": 604800, "HOUR": 3600, "MINUTE": 60, "SECOND": 1}[unit]
		return paren(opExpr(paren(opExpr(epoch(left), "-", epoch(right))), "/", numberLiteral(scale))), nil
	default:
		// https://www.postgresql.org/docs/current/functions-datetime.html
		v := extract("EPOCH", opExpr(left, "-", right))
		seconds := 1
		switch unit {
		case "WEEK":
			seconds = 604800
		case "DAY":
			seconds = 86400
		case "HOUR":
			seconds = 3600
		case "MINUTE":
			seconds = 60
		}
		if seconds != 1 {
			v = opExpr(v, "/", numberLiteral(seconds))
		}
		return castAs(v, "BIGINT"), nil
	}
}

func boundaryStart(x ast.Expression, unit string, to keywords.SQLDialect) (ast.Expression, error) {
	if unit != "second" {
		return truncDate(x, unit, to)
	}
	switch to {
	case dSQLite:
		return x, nil
	case dOracle:
		return castAs(x, "DATE"), nil
	case dMySQL, dMariaDB:
		// A cast alone can round a fractional second up.
		// https://dev.mysql.com/doc/refman/8.4/en/fractional-seconds.html
		return castAs(call("DATE_FORMAT", x, stringLiteralOf("%Y-%m-%d %H:%i:%s")), "DATETIME"), nil
	default:
		return call("DATE_TRUNC", stringLiteralOf("second"), x), nil
	}
}
