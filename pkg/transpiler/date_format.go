// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"unicode"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func translateDateFormat(f *ast.FunctionCall, name string, from, to keywords.SQLDialect) (ast.Expression, error) {
	a := f.Arguments
	if to == dBigQuery || to == dGeneric {
		return f, nil
	}
	switch name {
	case "TRUNC":
		if from != dOracle || !truncSysdate(f) {
			return f, refuseDateTrunc(f, from, to)
		}
		// Oracle TRUNC defaults to midnight.
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/TRUNC-date.html
		if len(a) == 1 || len(a) == 2 && isString(a[1], "DD") {
			return &ast.Identifier{Name: "CURRENT_DATE"}, nil
		}
		if len(a) == 2 && isString(a[1], "MM") && (to == dPostgres || to == dSnowflake || to == dRedshift || to == dClickHouse) {
			return call("DATE_TRUNC", stringLiteralOf("month"), currentTimestamp(to)), nil
		}
		return nil, dateFormatError(f, to, "use a supported calendar unit for truncating the current timestamp")
	case "DATE_TRUNC":
		if from != dPostgres && from != dSnowflake && from != dRedshift {
			return f, nil
		}
		return writeDateTrunc(f, to)
	case "TO_CHAR":
		if !usesToChar(from) {
			return f, nil
		}
	case "STRFTIME":
		if from != dSQLite {
			return f, nil
		}
	case "DATE_FORMAT":
		if !mysqlFamily(from) {
			return f, nil
		}
	}
	if len(a) != 2 {
		return nil, dateFormatError(f, to, "write a value and a literal format without modifiers")
	}
	value, format := a[0], a[1]
	if from == dSQLite {
		format, value = value, format
	}
	pattern, ok := stringLiteral(withoutParens(format))
	if !ok {
		return nil, dateFormatError(f, to, "write the date format as a string literal")
	}
	parts, numeric, ok := parseDateFormat(pattern, from)
	if numeric {
		return f, nil
	}
	if !ok || pattern == "" && (to == dOracle || from == dOracle) {
		return nil, dateFormatError(f, to, "use date elements with the same meaning and padding on both engines")
	}
	if from == dSQLite && isString(value, "now") {
		value = utcTimestamp(to)
	} else if isStringLiteral(withoutParens(value)) && (to == dPostgres || to == dOracle || to == dSQLServer || to == dClickHouse) {
		return nil, dateFormatError(f, to, "write CAST('...' AS DATE) or supply a typed timestamp")
	}
	out, ok := renderDateFormat(parts, to)
	if !ok {
		return nil, dateFormatError(f, to, "choose a format with matching language, case, precision and padding")
	}
	switch to {
	case dSQLServer:
		// FORMAT follows the session language. These CONVERT styles do not.
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/format-transact-sql
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/cast-and-convert-transact-sql
		size, style := 10, 23
		switch out {
		case "%Y-%m-%d":
		case "%Y-%m-%d %H:%i:%s":
			size, style = 19, 120
		case "%Y-%m":
			size = 7
		default:
			return nil, dateFormatError(f, to, "use YYYY-MM, YYYY-MM-DD or YYYY-MM-DD HH24:MI:SS with CONVERT")
		}
		return call("CONVERT", call("CHAR", numberLiteral(size)), value, numberLiteral(style)), nil
	case dSQLite:
		return call("strftime", stringLiteralOf(out), value), nil
	case dClickHouse:
		return call("formatDateTime", value, stringLiteralOf(out)), nil
	case dMySQL, dMariaDB:
		return call("DATE_FORMAT", value, stringLiteralOf(out)), nil
	default:
		return call("TO_CHAR", value, stringLiteralOf(out)), nil
	}
}

func dateFormatError(f *ast.FunctionCall, to keywords.SQLDialect, hint string) *UnsupportedConstructError {
	return &UnsupportedConstructError{Construct: strings.ToUpper(f.Name) + "()", Pos: f.Pos, Target: to, Hint: hint}
}

func usesToChar(d keywords.SQLDialect) bool {
	return d == dPostgres || d == dOracle || d == dSnowflake || d == dRedshift
}

// A literal has no element. Keep the text separate even when it looks
// like another engine's element.
type datePiece struct {
	element string
	text    string
}

// The columns are MySQL, TO_CHAR, SQLite and ClickHouse. An empty cell
// has no equivalent. Longer TO_CHAR elements must precede their prefixes.
// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_date-format
// https://mariadb.com/kb/en/date_format/
// https://www.postgresql.org/docs/17/functions-formatting.html
// https://www.sqlite.org/lang_datefunc.html
// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#formatDateTime
// https://docs.aws.amazon.com/redshift/latest/dg/r_FORMAT_strings.html
// https://docs.snowflake.com/en/sql-reference/date-time-input-output
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Format-Models.html
type dateElement struct{ mysql, model, sqlite, clickhouse string }

var dateElements = [...]dateElement{
	{"%Y", "YYYY", "%Y", "%Y"},
	{"%y", "YY", "", "%y"},
	{"%m", "MM", "%m", "%m"},
	{"%j", "DDD", "%j", "%j"},
	{"%d", "DD", "%d", "%d"},
	{"%H", "HH24", "%H", "%H"},
	{"%h", "HH12", "", "%h"},
	{"%i", "MI", "%M", "%i"},
	{"%s", "SS", "%S", "%S"},
	{"%p", "AM", "", "%p"},
	{"%M", "FMMonth", "", "%M"},
	{"%W", "FMDay", "", "%W"},
	{"%b", "Mon", "", "%b"},
	{"%a", "Dy", "", "%a"},
	{"%e", "FMDD", "", "%e"},
	{"%v", "IW", "%V", "%V"},
	{"%x", "IYYY", "%G", "%G"},
	{"%w", "", "%w", "%w"},
	{"%f", "US", "", ""},
}

func (e dateElement) spelling(d keywords.SQLDialect) string {
	switch d {
	case dSQLite:
		return e.sqlite
	case dClickHouse:
		// Before 23.4 ClickHouse used %M for minutes. The width of %f
		// also depends on the version and input type.
		// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#formatDateTime
		return e.clickhouse
	case dMySQL, dMariaDB, dSQLServer:
		return e.mysql
	}
	// Oracle names depend on NLS_DATE_LANGUAGE. PostgreSQL FM suppresses
	// padding for the next field only. Oracle FM toggles padding.
	// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/TO_CHAR-datetime.html
	// https://www.postgresql.org/docs/17/functions-formatting.html
	switch e.mysql {
	case "%M", "%W", "%b", "%a", "%e":
		if d != dPostgres {
			return ""
		}
	case "%f":
		if d == dOracle || d == dSnowflake {
			return "FF6"
		}
	case "%j", "%x", "%v":
		if d == dSnowflake {
			return ""
		}
	}
	return e.model
}

func parseDateFormat(s string, from keywords.SQLDialect) (parts []datePiece, numeric, ok bool) {
	model := usesToChar(from)
	for len(s) > 0 {
		if model && s[0] == '"' {
			end := strings.IndexByte(s[1:], '"')
			if end < 0 {
				return nil, false, false
			}
			parts = append(parts, datePiece{text: s[1 : end+1]})
			s = s[end+2:]
			continue
		}
		if !model && strings.HasPrefix(s, "%%") {
			parts = append(parts, datePiece{text: "%"})
			s = s[2:]
			continue
		}
		if model && (s[0] == '9' || s[0] == '0' || hasPrefixFold(s, "fm9") || hasPrefixFold(s, "fm0")) && len(parts) == 0 {
			// Numeric TO_CHAR keeps the existing function checks.
			// https://www.postgresql.org/docs/17/functions-formatting.html
			return nil, true, false
		}
		var n int
		if model {
			n = strings.IndexFunc(s, func(r rune) bool { return r == '"' || unicode.IsLetter(r) })
		} else {
			n = strings.IndexByte(s, '%')
		}
		if n != 0 {
			if n < 0 {
				n = len(s)
			}
			parts = append(parts, datePiece{text: s[:n]})
			s = s[n:]
			continue
		}
		element, width := readDateElement(s, from)
		if width == 0 {
			return nil, false, false
		}
		parts = append(parts, datePiece{element: element})
		s = s[width:]
	}
	return parts, false, true
}

func readDateElement(s string, from keywords.SQLDialect) (string, int) {
	if mysqlFamily(from) && len(s) >= 2 {
		switch s[:2] {
		case "%S":
			return "%s", 2
		case "%I":
			return "%h", 2
		case "%T":
			return "%T", 2
		}
	}
	model := usesToChar(from)
	if model && hasPrefixFold(s, "ssss") { // seconds past midnight
		return "", 0
	}
	for _, e := range dateElements {
		code := e.spelling(from)
		if code == "" || len(s) < len(code) {
			continue
		}
		prefix := s[:len(code)]
		// Changing the model's case changes the output of names and AM.
		// https://www.postgresql.org/docs/17/functions-formatting.html
		if prefix == code || model && strings.EqualFold(prefix, code) && !namesText(e.mysql) {
			return e.mysql, len(code)
		}
	}
	if model && len(s) >= 2 {
		if strings.EqualFold(s[:2], "HH") {
			return "%h", 2
		}
		if s[:2] == "PM" {
			return "%p", 2
		}
	}
	return "", 0
}

func renderDateFormat(parts []datePiece, to keywords.SQLDialect) (string, bool) {
	var b strings.Builder
	for _, p := range parts {
		if p.element == "" {
			if usesToChar(to) {
				if strings.ContainsAny(p.text, "\"\\") {
					return "", false
				}
				quoted := false
				for _, r := range p.text {
					if unicode.IsLetter(r) != quoted {
						b.WriteByte('"')
						quoted = !quoted
					}
					b.WriteRune(r)
				}
				if quoted {
					b.WriteByte('"')
				}
			} else {
				b.WriteString(strings.ReplaceAll(p.text, "%", "%%"))
			}
			continue
		}
		var code string
		if p.element == "%T" {
			switch to {
			case dClickHouse, dMySQL, dMariaDB:
				code = "%T"
			case dSQLite:
				code = "%H:%M:%S"
			case dSQLServer:
				code = "%H:%i:%s"
			default:
				code = "HH24:MI:SS"
			}
		} else {
			for _, e := range dateElements {
				if e.mysql == p.element {
					code = e.spelling(to)
					break
				}
			}
		}
		if code == "" {
			return "", false
		}
		b.WriteString(code)
	}
	return b.String(), true
}

// DATE_TRUNC puts the part first. Oracle TRUNC puts it last and uses
// IW for the ISO week starting on Monday.
// https://www.postgresql.org/docs/17/functions-datetime.html#FUNCTIONS-DATETIME-TRUNC
// https://docs.snowflake.com/en/sql-reference/functions/date_trunc
// https://docs.aws.amazon.com/redshift/latest/dg/r_DATE_TRUNC.html
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/ROUND-and-TRUNC-Date-Functions.html
// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#dateTrunc
func writeDateTrunc(f *ast.FunctionCall, to keywords.SQLDialect) (ast.Expression, error) {
	refuse := func() (ast.Expression, error) {
		return nil, dateFormatError(f, to, "use a supported literal truncation unit and a date expression that can be evaluated once")
	}
	if len(f.Arguments) != 2 {
		return refuse()
	}
	unit, _ := stringLiteral(f.Arguments[0])
	x := f.Arguments[1]
	var oracle, mysql string
	switch strings.ToLower(unit) {
	case "year":
		oracle, mysql = "YYYY", "%Y-01-01"
	case "month":
		oracle, mysql = "MM", "%Y-%m-01"
	case "day":
		oracle, mysql = "DD", "%Y-%m-%d"
	case "hour":
		oracle, mysql = "HH24", "%Y-%m-%d %H:00:00"
	case "minute":
		oracle, mysql = "MI", "%Y-%m-%d %H:%i:00"
	case "week":
		oracle = "IW"
	case "quarter":
		oracle = "Q"
	default:
		return refuse()
	}
	switch to {
	case dSQLite:
		if out := sqliteTrunc(strings.ToLower(unit), x); out != nil {
			return out, nil
		}
	case dBigQuery:
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/datetime_functions#datetime_trunc
		if oracle == "IW" {
			unit = "ISOWEEK"
		}
		return call("DATETIME_TRUNC", call("DATETIME", x), &ast.Identifier{Name: strings.ToUpper(unit)}), nil
	case dPostgres, dSnowflake, dRedshift, dClickHouse:
		return f, nil
	case dOracle:
		return call("TRUNC", x, stringLiteralOf(oracle)), nil
	case dMySQL, dMariaDB:
		// WEEKDAY numbers Monday as zero.
		// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_weekday
		// https://mariadb.com/kb/en/weekday/
		if oracle == "Q" {
			if out := mysqlQuarter(x); out != nil {
				return out, nil
			}
		}
		if oracle == "IW" && repeatable(x) {
			if copyX, ok := cloneExpression(x); ok {
				base := &ast.CastExpression{Expr: call("DATE", x), Type: "DATETIME"}
				return call("DATE_SUB", base, &ast.IntervalExpression{ValueExpr: call("WEEKDAY", copyX), Unit: "DAY"}), nil
			}
		}
		if mysql != "" {
			return &ast.CastExpression{Expr: call("DATE_FORMAT", x, stringLiteralOf(mysql)), Type: "DATETIME"}, nil
		}
	case dSQLServer:
		// DATEFROMPARTS returns NULL if an argument is NULL.
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/datefromparts-transact-sql
		switch oracle {
		case "Q", "IW", "HH24", "MI":
			if out := sqlServerTrunc(strings.ToLower(unit), x); out != nil {
				return out, nil
			}
		case "DD":
			return &ast.CastExpression{Expr: x, Type: "DATE"}, nil
		case "YYYY":
			return call("DATEFROMPARTS", call("YEAR", x), numberLiteral(1), numberLiteral(1)), nil
		case "MM":
			if clock, ok := x.(*ast.FunctionCall); ok && clock.Name == "GETUTCDATE" && clock.NameQuote == 0 {
				base := castAs(stringLiteralOf("19000101"), "DATE")
				return call("DATEADD", &ast.Identifier{Name: "month"}, call("DATEDIFF", &ast.Identifier{Name: "month"}, stringLiteralOf("19000101"), x), base), nil
			}
			if repeatable(x) {
				if copyX, ok := cloneExpression(x); ok {
					return call("DATEFROMPARTS", call("YEAR", x), call("MONTH", copyX), numberLiteral(1)), nil
				}
			}
		}
	}
	return refuse()
}

// namesText reports whether a MySQL format code writes a name or AM / PM,
// whose letter case follows the letters of a PostgreSQL model.
func namesText(code string) bool {
	switch code {
	case "", "%M", "%W", "%b", "%a", "%p":
		return true
	}
	return false
}
