// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// fieldFunction reports whether name is a call such as YEAR(d) in from.
// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html
// https://learn.microsoft.com/en-us/sql/t-sql/functions/year-transact-sql
// https://docs.snowflake.com/en/sql-reference/functions/year
func fieldFunction(name string, from keywords.SQLDialect) bool {
	switch name {
	case "YEAR", "MONTH", "DAY":
		return mysqlFamily(from) || from == dSQLServer || from == dSnowflake
	case "QUARTER", "HOUR", "MINUTE", "SECOND", "DAYOFMONTH", "DAYOFYEAR", "DAYOFWEEK", "WEEKOFYEAR":
		return mysqlFamily(from) || from == dSnowflake
	case "WEEKDAY", "WEEK", "YEARWEEK":
		return mysqlFamily(from)
	case "DAYOFWEEKISO", "WEEKISO", "YEAROFWEEKISO":
		return from == dSnowflake
	}
	return false
}

// translateField writes a call such as YEAR(d) for a target that lacks it or
// counts from another number.
func translateField(f *ast.FunctionCall, name string, from, to keywords.SQLDialect) (ast.Expression, error) {
	a := f.Arguments
	if len(a) != 1 && !((name == "WEEK" || name == "YEARWEEK") && len(a) == 2) {
		return f, nil
	}
	if mysqlFamily(from) && mysqlFamily(to) {
		return f, nil
	}
	if lit, ok := a[0].(*ast.LiteralValue); ok && lit.Type == "int" {
		return f, nil // the type YEAR(4)
	}
	unit := name
	switch name {
	case "DAYOFMONTH":
		unit = "DAY"
	case "DAYOFYEAR":
		unit = "DOY"
	case "DAYOFWEEK":
		// MySQL counts from 1 for Sunday, Snowflake from 0.
		unit = "DOW"
	case "WEEKDAY", "DAYOFWEEKISO":
		// WEEKDAY counts from 0 for Monday.
		unit = "ISODOW"
	case "WEEKOFYEAR", "WEEKISO":
		if name == "WEEKOFYEAR" && from == dSnowflake {
			// The WEEK_OF_YEAR_POLICY setting changes it.
			// https://docs.snowflake.com/en/sql-reference/functions/year
			return nil, dateFormatError(f, to, "use WEEKISO for ISO weeks")
		}
		unit = "ISO_WEEK"
	case "YEAROFWEEKISO":
		unit = "ISOYEAR"
	case "YEARWEEK":
		// ClickHouse has the function with the modes of MySQL.
		if to == dClickHouse {
			return f, nil
		}
		return nil, dateFormatError(f, to, "write the year and the week with the target's functions")
	case "WEEK":
		// Modes 1 and 3 differ at the start of the year only. toWeek has the
		// modes of MySQL.
		// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_week
		// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#toWeek
		if to == dClickHouse {
			return f, nil
		}
		if len(a) != 2 || !isIntText(a[1], "3") {
			return nil, dateFormatError(f, to, "use WEEK(d, 3) for ISO weeks")
		}
		unit = "ISO_WEEK"
	default:
		// Targets with the same function.
		// https://clickhouse.com/docs/sql-reference/functions/date-time-functions
		if to == dSnowflake || to == dClickHouse || mysqlFamily(to) {
			a[0] = fieldSource(a[0], to)
			return f, nil
		}
	}
	if to == dSQLServer && unit != "DOW" && unit != "ISODOW" && unit != "ISO_WEEK" {
		return f, nil // YEAR, MONTH and DAY exist, a later rule writes DATEPART
	}
	x := fieldSource(a[0], to)
	out := calendarField(unit, x, to)
	if out == nil {
		return nil, dateFormatError(f, to, "compute the field from a date")
	}
	switch {
	case name == "DAYOFWEEK" && mysqlFamily(from):
		out = paren(opExpr(out, "+", numberLiteral(1)))
	case name == "WEEKDAY":
		out = paren(opExpr(out, "-", numberLiteral(1)))
	}
	if from == dSQLServer && to == dPostgres {
		// SQL Server divides the integer as an integer.
		out = castAs(out, "INTEGER")
	}
	return out, nil
}

func isIntText(e ast.Expression, text string) bool {
	lit, ok := e.(*ast.LiteralValue)
	return ok && lit.Type == "int" && lit.Value == text
}

// fieldSource gives a date text a type where EXTRACT needs one.
func fieldSource(x ast.Expression, to keywords.SQLDialect) ast.Expression {
	text, ok := stringLiteral(withoutParens(x))
	if !ok {
		return x
	}
	switch to {
	case dPostgres, dRedshift, dOracle, dBigQuery, dSnowflake:
		typ := "DATE"
		if len(text) > len("2006-01-02") {
			typ = "TIMESTAMP"
		}
		return &ast.TypedLiteral{TypeName: typ, Value: text}
	case dClickHouse:
		if len(text) > len("2006-01-02") {
			return call("toDateTime", x)
		}
		return call("toDate", x)
	}
	return x
}

// weekField writes the fields that depend on the day a week starts with:
// DOW counts from 0 for Sunday, ISODOW from 1 for Monday, and ISOYEAR is the
// year of the ISO week. It returns nil without a form for the target.
func weekField(unit string, x ast.Expression, to keywords.SQLDialect) ast.Expression {
	// Turns a count from 0 for Sunday into one from 1 for Monday.
	mondayFirst := func(sunday ast.Expression, add int) ast.Expression {
		sum := opExpr(sunday, "+", numberLiteral(add))
		if to == dBigQuery || to == dRedshift {
			return paren(opExpr(call("MOD", sum, numberLiteral(7)), "+", numberLiteral(1)))
		}
		return paren(opExpr(opExpr(paren(sum), "%", numberLiteral(7)), "+", numberLiteral(1)))
	}
	switch to {
	case dMySQL, dMariaDB:
		// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_dayofweek
		switch unit {
		case "DOW":
			return paren(opExpr(call("DAYOFWEEK", x), "-", numberLiteral(1)))
		case "ISODOW":
			return paren(opExpr(call("WEEKDAY", x), "+", numberLiteral(1)))
		}
		return paren(opExpr(call("YEARWEEK", x, numberLiteral(3)), "DIV", numberLiteral(100)))
	case dSQLite:
		// https://www.sqlite.org/lang_datefunc.html
		sunday := castAs(call("strftime", stringLiteralOf("%w"), x), "INTEGER")
		switch unit {
		case "DOW":
			return sunday
		case "ISODOW":
			return mondayFirst(sunday, 6)
		}
	case dClickHouse:
		// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#toDayOfWeek
		switch unit {
		case "DOW":
			return paren(opExpr(call("toDayOfWeek", x), "%", numberLiteral(7)))
		case "ISODOW":
			return call("toDayOfWeek", x)
		}
		return call("toISOYear", x)
	case dSnowflake:
		// The WEEK_START setting changes DAYOFWEEK.
		// https://docs.snowflake.com/en/sql-reference/functions/year
		switch unit {
		case "DOW":
			return call("MOD", call("DAYOFWEEKISO", x), numberLiteral(7))
		case "ISODOW":
			return call("DAYOFWEEKISO", x)
		}
		return call("YEAROFWEEKISO", x)
	case dBigQuery:
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/date_functions#extract
		switch unit {
		case "DOW":
			return paren(opExpr(extract("DAYOFWEEK", x), "-", numberLiteral(1)))
		case "ISODOW":
			return mondayFirst(extract("DAYOFWEEK", x), 5)
		}
		return extract("ISOYEAR", x)
	case dOracle:
		// The day of the week in TO_CHAR follows the session territory.
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/ROUND-and-TRUNC-Date-Functions.html
		if unit == "ISOYEAR" {
			return call("TO_NUMBER", call("TO_CHAR", x, stringLiteralOf("IYYY")))
		}
		y, ok := repeatCopy(x)
		if !ok {
			return nil
		}
		day := opExpr(opExpr(call("TRUNC", x), "-", call("TRUNC", y, stringLiteralOf("IW"))), "+", numberLiteral(1))
		if unit == "DOW" {
			return call("MOD", day, numberLiteral(7))
		}
		return paren(day)
	case dSQLServer:
		// DATEFIRST changes the weekday part. 1753-01-01 was a Monday.
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/datepart-transact-sql
		days := call("DATEDIFF", &ast.Identifier{Name: "day"}, stringLiteralOf("17530101"), x)
		switch unit {
		case "DOW":
			return paren(opExpr(paren(opExpr(days, "+", numberLiteral(1))), "%", numberLiteral(7)))
		case "ISODOW":
			return paren(opExpr(opExpr(days, "%", numberLiteral(7)), "+", numberLiteral(1)))
		}
	case dRedshift:
		// https://docs.aws.amazon.com/redshift/latest/dg/r_Dateparts_for_datetime_functions.html
		switch unit {
		case "DOW":
			return extract("DOW", x)
		case "ISODOW":
			return mondayFirst(extract("DOW", x), 6)
		}
	default:
		return extract(unit, x)
	}
	return nil
}

// offsetText refuses a date text with a UTC offset among the arguments of f.
// MySQL converts it to the time zone of the session; the others keep the day
// as written, or convert it to UTC.
//
//	https://dev.mysql.com/doc/refman/8.4/en/date-and-time-literals.html
func offsetText(f *ast.FunctionCall, to keywords.SQLDialect) error {
	for _, a := range f.Arguments {
		s, ok := stringLiteral(withoutParens(a))
		n := len(s)
		if !ok || n < len("2006-01-02 15:04+01:00") || s[4] != '-' || s[n-3] != ':' || s[n-6] != '+' && s[n-6] != '-' {
			continue
		}
		return &UnsupportedConstructError{Construct: strings.ToUpper(f.Name) + "() of a text with a time-zone offset", Pos: f.Pos, Target: to,
			Hint: "MySQL converts it to the time zone of the session; write the local time without the offset"}
	}
	return nil
}
