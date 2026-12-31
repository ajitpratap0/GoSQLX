// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The singular field names and plural interval names are distinct calls.
// https://clickhouse.com/docs/sql-reference/functions/date-time-functions
func clickDateFunction(name string) bool {
	switch name {
	case "TODAY", "YESTERDAY", "TODATE", "TODATETIME", "TOYEAR", "TOMONTH", "TODAYOFMONTH", "TOHOUR", "TOMINUTE", "TOSECOND", "TOYYYYMM",
		"TOSTARTOFYEAR", "TOSTARTOFQUARTER", "TOSTARTOFMONTH", "TOMONDAY", "TOSTARTOFWEEK", "TOSTARTOFDAY", "TOSTARTOFHOUR", "TOSTARTOFMINUTE":
		return true
	}
	return clickShiftUnit(name) != ""
}

func clickShiftUnit(name string) string {
	word, ok := strings.CutPrefix(name, "ADD")
	if !ok {
		word, ok = strings.CutPrefix(name, "SUBTRACT")
	}
	if ok {
		switch word {
		case "YEARS", "QUARTERS", "MONTHS", "WEEKS", "DAYS", "HOURS", "MINUTES", "SECONDS", "MILLISECONDS", "MICROSECONDS", "NANOSECONDS":
			return strings.TrimSuffix(word, "S")
		}
	}
	return ""
}

// ClickHouse starts a week on Sunday in mode zero. Shifting through a
// Monday truncation would overflow at the top of the date range.
// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#toStartOfWeek
func clickDate(f *ast.FunctionCall, name string, to keywords.SQLDialect) (ast.Expression, error) {
	a := f.Arguments
	refuse := func(hint string) (ast.Expression, error) { return nil, dateFormatError(f, to, hint) }
	if unit := clickShiftUnit(name); unit != "" && len(a) == 2 {
		return dateShift{base: a[0], amount: a[1], unit: unit, subtract: strings.HasPrefix(name, "SUBTRACT"), construct: f.Name + "()", pos: f.Pos, typedBase: true}.write(to)
	}
	if len(a) == 0 && (name == "TODAY" || name == "YESTERDAY") {
		today := &ast.Identifier{Name: "CURRENT_DATE"}
		if name == "TODAY" {
			return today, nil
		}
		return dateShift{base: today, amount: numberLiteral(1), subtract: true, unit: "DAY", construct: f.Name + "()", pos: f.Pos}.write(to)
	}
	if name == "TOSTARTOFWEEK" {
		if len(a) == 1 || len(a) == 2 && isNumber(a[1], "0") {
			if to == dSQLite {
				return call("datetime", a[0], stringLiteralOf("weekday 6"), stringLiteralOf("-6 days"), stringLiteralOf("start of day")), nil
			}
			return refuse("specify a Sunday week start explicitly or use mode 1 for Monday")
		}
		if len(a) != 2 || !isNumber(a[1], "1") {
			return refuse("use week mode 0 or 1 without a time zone")
		}
		a = a[:1]
	}
	if len(a) != 1 {
		return refuse("supply one date without a time zone, and a count for a shift")
	}
	x := a[0]
	switch name {
	case "TODATE":
		// Numbers can mean either days or seconds since 1970.
		// https://clickhouse.com/docs/sql-reference/functions/type-conversion-functions#toDate
		if numericDateInput(x) {
			return refuse("specify whether the number counts days or seconds since 1970")
		}
		switch to {
		case dOracle:
			return call("TRUNC", x), nil
		case dSQLite:
			return call("date", x), nil
		case dMySQL, dMariaDB:
			return call("DATE", x), nil
		default:
			return castAs(x, "DATE"), nil
		}
	case "TODATETIME":
		if numericDateInput(x) || to == dOracle && isStringLiteral(x) {
			return refuse("write a timestamp of the target")
		}
		typ := "TIMESTAMP"
		switch to {
		case dSQLite:
			return call("datetime", x), nil
		case dMySQL, dMariaDB, dBigQuery:
			typ = "DATETIME"
		case dSQLServer:
			typ = "DATETIME2"
		}
		return castAs(x, typ), nil
	case "TOYEAR", "TOMONTH", "TODAYOFMONTH", "TOHOUR", "TOMINUTE", "TOSECOND":
		unit := name[2:]
		if unit == "DAYOFMONTH" {
			unit = "DAY"
		}
		return calendarField(unit, x, to), nil
	case "TOYYYYMM":
		// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#toYYYYMM
		y, ok := repeatCopy(x)
		if !ok {
			return refuse("use a repeatable date for its year and month")
		}
		return paren(opExpr(opExpr(calendarField("YEAR", x, to), "*", numberLiteral(100)), "+", calendarField("MONTH", y, to))), nil
	}
	if name == "TOMONDAY" {
		name = "TOSTARTOFWEEK"
	}
	if unit, ok := strings.CutPrefix(name, "TOSTARTOF"); ok {
		out, err := truncDate(x, strings.ToLower(unit), to)
		if err != nil {
			return refuse("use a repeatable date and a supported calendar unit")
		}
		// These return a Date, where DATE_TRUNC returns a timestamp.
		// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#toStartOfMonth
		if unit == "YEAR" || unit == "QUARTER" || unit == "MONTH" || unit == "WEEK" {
			switch to {
			case dPostgres, dRedshift, dSnowflake:
				return castAs(out, "DATE"), nil
			}
		}
		return out, nil
	}
	return refuse("supply a date and a whole number of units")
}

func numericDateInput(e ast.Expression) bool {
	if numberExpression(e) {
		return true
	}
	switch x := withoutParens(e).(type) {
	case *ast.BinaryExpression:
		return (x.Operator == "+" || x.Operator == "-") && numericDateInput(x.Left) && numericDateInput(x.Right)
	case *ast.UnaryExpression:
		return (x.Operator == ast.Plus || x.Operator == ast.Minus) && numericDateInput(x.Expr)
	case *ast.CastExpression:
		name := strings.ToUpper(x.Type)
		return strings.HasPrefix(name, "INT") || strings.HasPrefix(name, "UINT") || strings.HasPrefix(name, "FLOAT") || strings.HasPrefix(name, "DECIMAL")
	case *ast.FunctionCall:
		name := strings.ToUpper(x.Name)
		return x.NameQuote == 0 && (strings.HasPrefix(name, "TOINT") || strings.HasPrefix(name, "TOUINT") || strings.HasPrefix(name, "TOFLOAT") || strings.HasPrefix(name, "TODECIMAL"))
	}
	return false
}

func repeatCopy(x ast.Expression) (ast.Expression, bool) {
	if !repeatable(x) || tooLargeToRepeat(x) {
		return nil, false
	}
	return cloneExpression(x)
}

// SQLite's weekday modifier moves forward, including today. The six
// days before the next Sunday start the current Monday week.
// https://www.sqlite.org/lang_datefunc.html#modifiers
func sqliteTrunc(unit string, x ast.Expression) ast.Expression {
	switch unit {
	case "week":
		return call("datetime", x, stringLiteralOf("weekday 0"), stringLiteralOf("-6 days"), stringLiteralOf("start of day"))
	case "hour":
		return call("strftime", stringLiteralOf("%Y-%m-%d %H:00:00"), x)
	case "minute":
		return call("strftime", stringLiteralOf("%Y-%m-%d %H:%M:00"), x)
	case "quarter":
		y, ok := repeatCopy(x)
		if !ok {
			return nil
		}
		offset := opExpr(paren(opExpr(calendarField("MONTH", y, dSQLite), "-", numberLiteral(1))), "%", numberLiteral(3))
		return call("datetime", x, stringLiteralOf("start of month"), call("printf", stringLiteralOf("-%d months"), offset))
	default:
		return call("datetime", x, stringLiteralOf("start of "+unit))
	}
}

// MAKEDATE starts at January 1. Adding whole quarters keeps the day at 1.
// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_makedate
// https://mariadb.com/kb/en/makedate/
func mysqlQuarter(x ast.Expression) ast.Expression {
	y, ok := repeatCopy(x)
	if !ok {
		return nil
	}
	base := castAs(call("MAKEDATE", call("YEAR", x), numberLiteral(1)), "DATETIME")
	return call("DATE_ADD", base, &ast.IntervalExpression{ValueExpr: paren(opExpr(call("QUARTER", y), "-", numberLiteral(1))), Unit: "QUARTER"})
}

// Use a Monday at the start of the date range so the remainder cannot
// be negative. Count subday boundaries from midnight to stay within int.
// https://learn.microsoft.com/en-us/sql/t-sql/data-types/date-transact-sql
// https://learn.microsoft.com/en-us/sql/t-sql/functions/datediff-transact-sql
// https://learn.microsoft.com/en-us/sql/t-sql/functions/dateadd-transact-sql
func sqlServerTrunc(unit string, x ast.Expression) ast.Expression {
	y, ok := repeatCopy(x)
	if !ok {
		return nil
	}
	switch unit {
	case "quarter":
		q := call("DATEPART", &ast.Identifier{Name: "quarter"}, y)
		month := opExpr(opExpr(paren(opExpr(q, "-", numberLiteral(1))), "*", numberLiteral(3)), "+", numberLiteral(1))
		return call("DATEFROMPARTS", call("YEAR", x), month, numberLiteral(1))
	case "week":
		days := call("DATEDIFF", &ast.Identifier{Name: "day"}, castAs(stringLiteralOf("00010101"), "DATE"), x)
		n := &ast.UnaryExpression{Operator: ast.Minus, Expr: paren(opExpr(days, "%", numberLiteral(7)))}
		return call("DATEADD", &ast.Identifier{Name: "day"}, n, castAs(y, "DATE"))
	case "hour", "minute":
		z, ok := cloneExpression(y)
		if !ok {
			return nil
		}
		n := call("DATEDIFF", &ast.Identifier{Name: unit}, castAs(x, "DATE"), y)
		return call("DATEADD", &ast.Identifier{Name: unit}, n, castAs(castAs(z, "DATE"), "DATETIME2"))
	}
	return nil
}
