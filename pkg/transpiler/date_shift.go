// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"math"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// Screen the common substrings in UPDATE, updated_at and TIMESTAMP
// before paying for an expression walk.
func dateCallsNeeded(words wordSet, sql string, from, to keywords.SQLDialect) bool {
	if smallCallsNeeded(words, sql, from) {
		return true
	}
	if from == dSQLite && (containsFold(sql, "julianday") || containsFold(sql, "unixepoch") ||
		words.has(wordDate|wordTime) && sqliteDateNeeded(sql)) {
		return true
	}
	if words.has(wordInterval|wordToChar) || words.has(wordNow) && (to == dSnowflake || to == dRedshift || strings.ContainsAny(sql, "\"`[")) {
		return true
	}
	if mysqlFamily(from) && !mysqlFamily(to) && words.has(wordNow|wordTime) && nowWithPrecision(sql, to) {
		return true
	}
	if !words.has(wordDate | wordTime) {
		return false
	}
	for i := 0; i+4 <= len(sql); i++ {
		switch sql[i] | 0x20 {
		case 'd':
			if hasPrefixFold(sql[i:], "date_") || hasPrefixFold(sql[i:], "dateadd") || hasPrefixFold(sql[i:], "datediff") || hasPrefixFold(sql[i:], "datepart") || hasPrefixFold(sql[i:], "datename") {
				return true
			}
		case 'a':
			if hasPrefixFold(sql[i:], "adddate") {
				return true
			}
		case 's':
			if hasPrefixFold(sql[i:], "subdate") || hasPrefixFold(sql[i:], "sysdate") || hasPrefixFold(sql[i:], "systimestamp") ||
				hasPrefixFold(sql[i:], "sysutc") || hasPrefixFold(sql[i:], "strftime") {
				return true
			}
		case 'g':
			if hasPrefixFold(sql[i:], "getdate") || hasPrefixFold(sql[i:], "getutc") {
				return true
			}
		case 'c':
			if hasPrefixFold(sql[i:], "curdate") || hasPrefixFold(sql[i:], "curtime") || hasPrefixFold(sql[i:], "current_date") {
				return true
			}
		}
	}
	return false
}

// A dateShift keeps the subtraction separate until the target chooses
// between a signed argument and a subtraction operator.
type dateShift struct {
	base, amount ast.Expression
	unit         string
	subtract     bool
	firstOfMonth bool
	typedBase    bool
	construct    string
	pos          models.Location
}

// A refused expression can stay in its slot while the walk checks the
// other calls. The caller stops the statement before applying later rules.
func rewriteCalls(stmt ast.Statement, to keywords.SQLDialect, pending *julianDays, fn func(ast.Expression) (ast.Expression, error)) error {
	var found []*UnsupportedConstructError
	err := rules.RewriteExpressions(stmt, func(e ast.Expression) (ast.Expression, error) {
		r, err := fn(e)
		if refusal, ok := err.(*UnsupportedConstructError); ok {
			found = append(found, refusal)
			return e, nil
		}
		return r, err
	})
	if err != nil {
		return err
	}
	for f := range *pending {
		found = append(found, dateFormatError(f, to, "subtract two julianday calls to get a duration"))
	}
	return allFound(found)
}

// The parser drops optional delimiters. As in populationAggregates,
// recover them at the original call site before rewriting a built-in.
func quotedDateCall(f *ast.FunctionCall, sql string, lines *[]int) bool {
	if f.Pos.Line < 1 || f.Pos.Column < 1 {
		return false
	}
	off := f.Pos.Column - 1
	if f.Pos.Line > 1 || strings.HasPrefix(sql, "\uFEFF") {
		if *lines == nil {
			*lines = lineOffsets(sql)
		}
		if f.Pos.Line > len(*lines) {
			return false
		}
		off += (*lines)[f.Pos.Line-1]
	}
	if off >= len(sql) || strings.IndexByte("\"[`", sql[off]) < 0 {
		return false
	}
	f.NameQuote = ast.QuotedName(rune(sql[off]))
	return true
}

func dateFunction(name string) bool {
	switch name {
	case "DATEDIFF", "DATEPART", "DATENAME", "ADD_MONTHS", "DATE", "TIME", "DATETIME", "JULIANDAY", "UNIXEPOCH", "CURRENT_TIMESTAMP", "DATE_ADD", "DATE_SUB", "ADDDATE", "SUBDATE", "DATEADD", "CURDATE", "CURRENT_DATE", "CURTIME", "NOW",
		"GETDATE", "GETUTCDATE", "SYSUTCDATETIME", "DATE_FORMAT", "TO_CHAR", "STRFTIME", "DATE_TRUNC", "TRUNC":
		return true
	}
	return false
}

func bareDateWord(e ast.Expression, name string) bool {
	id, ok := withoutParens(e).(*ast.Identifier)
	return ok && id.Table == "" && !id.Quoted && id.QuoteStyle == 0 && strings.EqualFold(id.Name, name)
}

func truncSysdate(e ast.Expression) bool {
	f, ok := withoutParens(e).(*ast.FunctionCall)
	return ok && f.NameQuote == 0 && strings.EqualFold(f.Name, "TRUNC") && len(f.Arguments) > 0 && bareDateWord(f.Arguments[0], "SYSDATE")
}

// Keep the clock visible to translateCalls. A containing ROUND or
// unrecognised arithmetic expression still owns its original refusal.
func (w *hazardWalk) deferSysdate(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.BinaryExpression:
		if x.Operator != "+" && x.Operator != "-" {
			return false
		}
		if bareDateWord(x.Left, "SYSDATE") {
			return w.arith[withoutParens(x.Left)] == ""
		}
		_, iv := withoutParens(x.Right).(*ast.IntervalExpression)
		if !iv && bareDateWord(x.Left, "SYSTIMESTAMP") {
			w.found = append(w.found, &UnsupportedConstructError{Construct: "Oracle SYSTIMESTAMP in date arithmetic", Pos: x.Pos, Target: w.to, Hint: "write a single-unit interval for a timestamp shift"})
			return true
		}
		if !truncSysdate(x.Left) {
			return false
		}
		f, _ := withoutParens(x.Left).(*ast.FunctionCall)
		return (iv || len(f.Arguments) == 1) && w.arith[withoutParens(f.Arguments[0])] == ""
	case *ast.FunctionCall:
		return truncSysdate(x) && w.arith[withoutParens(x.Arguments[0])] == ""
	}
	return false
}

// Oracle SYSTIMESTAMP includes the offset. SQL Server CURRENT_TIMESTAMP loses it.
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SYSTIMESTAMP.html
// https://learn.microsoft.com/en-us/sql/t-sql/functions/sysdatetimeoffset-transact-sql
func currentTimestamp(to keywords.SQLDialect) ast.Expression {
	if to == dSQLServer {
		return call("SYSDATETIMEOFFSET")
	}
	return &ast.Identifier{Name: "CURRENT_TIMESTAMP"}
}

// GETUTCDATE and SYSUTCDATETIME return UTC without a zone.
// https://learn.microsoft.com/en-us/sql/t-sql/functions/getutcdate-transact-sql
// https://learn.microsoft.com/en-us/sql/t-sql/functions/sysutcdatetime-transact-sql
func utcTimestamp(to keywords.SQLDialect) ast.Expression {
	switch to {
	case dPostgres:
		// https://www.postgresql.org/docs/17/functions-datetime.html#FUNCTIONS-DATETIME-ZONECONVERT
		return &ast.AtTimeZoneExpression{Expr: currentTimestamp(to), Zone: stringLiteralOf("UTC")}
	case dMySQL, dMariaDB:
		// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_utc-timestamp
		// https://mariadb.com/kb/en/utc_timestamp/
		return call("UTC_TIMESTAMP", numberLiteral(3))
	case dOracle:
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/SYS_EXTRACT_UTC.html
		return call("SYS_EXTRACT_UTC", &ast.Identifier{Name: "SYSTIMESTAMP"})
	case dSnowflake:
		// https://docs.snowflake.com/en/sql-reference/functions/sysdate
		return call("SYSDATE")
	case dClickHouse:
		// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#now64
		return call("now64", numberLiteral(3), stringLiteralOf("UTC"))
	case dRedshift:
		// https://docs.aws.amazon.com/redshift/latest/dg/r_SYSDATE.html
		return &ast.Identifier{Name: "SYSDATE"}
	case dSQLServer:
		return call("GETUTCDATE")
	default:
		// SQLite uses UTC for the current timestamp.
		// https://www.sqlite.org/lang_datefunc.html
		return currentTimestamp(to)
	}
}

func translateDateCall(f *ast.FunctionCall, name string, from, to keywords.SQLDialect) (ast.Expression, error) {
	a := f.Arguments
	// CURRENT_DATE follows the existing target rules for Oracle and SQL Server.
	// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_curdate
	if mysqlFamily(from) && len(a) == 0 {
		switch name {
		case "CURDATE", "CURRENT_DATE":
			return &ast.Identifier{Name: "CURRENT_DATE"}, nil
		case "CURTIME":
			switch to {
			case dMySQL, dMariaDB, dBigQuery:
				return f, nil
			case dSQLServer:
				return &ast.CastExpression{Expr: call("GETDATE"), Type: "TIME"}, nil
			case dOracle, dClickHouse, dRedshift:
				return nil, &UnsupportedConstructError{Construct: name + "()", Pos: f.Pos, Target: to, Hint: "specify how to represent a time without a date"}
			}
			return &ast.Identifier{Name: "CURRENT_TIME"}, nil
		}
	}
	if name == "NOW" && mysqlFamily(from) && len(a) == 1 {
		return translateNow(f, to)
	}
	if to == dBigQuery || to == dGeneric {
		return f, nil
	}
	if from == dSQLServer && len(a) == 0 {
		switch name {
		case "GETUTCDATE", "SYSUTCDATETIME":
			return utcTimestamp(to), nil
		case "GETDATE":
			return currentTimestamp(to), nil
		}
	}
	if name == "NOW" && len(a) == 0 && (mysqlFamily(from) || from == dPostgres) && (to == dSnowflake || to == dRedshift) {
		return currentTimestamp(to), nil
	}
	s := dateShift{construct: name + "()", pos: f.Pos}
	switch name {
	case "DATEADD":
		if from != dSQLServer && from != dSnowflake && from != dRedshift {
			return f, nil
		}
		if len(a) == 3 {
			word, _ := stringLiteral(a[0])
			if id, ok := a[0].(*ast.Identifier); ok && id.Table == "" && id.QuoteStyle == 0 && !id.Quoted {
				word = id.Name
			}
			s.unit = datePart(word, from)
			s.base, s.amount = a[2], a[1]
		}
	case "DATE_ADD", "DATE_SUB", "ADDDATE", "SUBDATE":
		if !mysqlFamily(from) {
			// SQL Server cannot pass an interval to a user function.
			// https://learn.microsoft.com/en-us/sql/t-sql/data-types/data-types-transact-sql
			if to == dSQLServer && len(a) == 2 {
				if _, ok := a[1].(*ast.IntervalExpression); ok {
					return s.refuse(to, "pass the amount and unit separately to the user function")
				}
			}
			return f, nil
		}
		if len(a) == 2 {
			s.base, s.subtract = a[0], name == "DATE_SUB" || name == "SUBDATE"
			if iv, ok := withoutParens(a[1]).(*ast.IntervalExpression); ok {
				s.readInterval(iv)
			} else if name == "ADDDATE" || name == "SUBDATE" {
				// The two-argument shorthand measures days.
				// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_adddate
				// https://mariadb.com/kb/en/adddate/
				s.unit, s.amount = "DAY", a[1]
			}
		}
	default:
		return f, nil
	}
	return s.write(to)
}

func translateDateBinary(b *ast.BinaryExpression, from, to keywords.SQLDialect) (ast.Expression, error) {
	if b == nil || b.CustomOp != nil || (b.Operator != "+" && b.Operator != "-") || to == dBigQuery && from != dClickHouse || to == dGeneric {
		return b, nil
	}
	if !mysqlFamily(from) && from != dPostgres && from != dGeneric && from != dOracle && from != dClickHouse && to != dSQLite && to != dOracle {
		return b, nil
	}
	s := dateShift{base: b.Left, typedBase: from == dClickHouse, subtract: b.Operator == "-", pos: b.Pos, construct: "INTERVAL"}
	iv, ok := withoutParens(b.Right).(*ast.IntervalExpression)
	if !ok && !s.subtract {
		if iv, ok = withoutParens(b.Left).(*ast.IntervalExpression); ok {
			s.base = b.Right
		}
	}
	// The child rewrite has already turned TRUNC(SYSDATE) into the
	// target's CURRENT_DATE. A source CURRENT_DATE keeps its own hazard.
	if from == dOracle && (bareDateWord(s.base, "SYSDATE") || bareDateWord(s.base, "CURRENT_DATE")) {
		if bareDateWord(s.base, "SYSDATE") {
			s.base = &ast.Identifier{Name: "CURRENT_TIMESTAMP"}
		}
		if !ok {
			// Subtracting another DATE gives a number of days. Without a schema
			// the right column of a subtraction could itself be a DATE.
			// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Data-Types.html
			s.construct = "Oracle SYSDATE in date arithmetic"
			rhs := withoutParens(b.Right)
			_, literal := intValue(rhs)
			column := isBareColumn(rhs) && !bareDateWord(rhs, "SYSDATE") && !bareDateWord(rhs, "CURRENT_DATE") && !bareDateWord(rhs, "CURRENT_TIMESTAMP")
			if !literal && (s.subtract || !column) {
				return s.refuse(to, "use an explicit single-unit interval for a day count or a date difference for two dates")
			}
			s.unit, s.amount = "DAY", b.Right
			return s.write(to)
		}
	}
	if !ok {
		return b, nil
	}
	s.readInterval(iv)
	if to == dSQLite || to == dOracle {
		if date, ok := withoutParens(s.base).(*ast.TypedLiteral); ok && strings.EqualFold(date.TypeName, "DATE") {
			return s.literalShift(date, from, to)
		}
	}
	return s.write(to)
}

func (s *dateShift) readInterval(iv *ast.IntervalExpression) {
	word := iv.Unit
	s.amount = iv.ValueExpr
	if s.amount == nil {
		n := strings.TrimSpace(iv.Value)
		word = iv.Qualifier
		if word == "" {
			fields := strings.Fields(n)
			if len(fields) != 2 {
				return
			}
			n, word = fields[0], fields[1]
		}
		// Only parsed integers may enter an unquoted SQL expression.
		v, err := strconv.ParseInt(n, 10, 64)
		if err != nil {
			return
		}
		s.amount = intLiteral(strconv.FormatInt(v, 10))
	}
	s.unit = datePart(word, dGeneric)
}

// The short date parts are dialect specific. In particular SQL Server
// reads m as month and Redshift reads it as minute.
// https://learn.microsoft.com/en-us/sql/t-sql/functions/dateadd-transact-sql
// https://docs.snowflake.com/en/sql-reference/functions-date-time#supported-date-and-time-parts
// https://docs.aws.amazon.com/redshift/latest/dg/r_Dateparts_for_datetime_functions.html
// https://www.postgresql.org/docs/17/datatype-datetime.html#DATATYPE-INTERVAL-INPUT
func datePart(word string, from keywords.SQLDialect) string {
	switch strings.ToUpper(word) {
	case "MILLENNIUM", "MILLENNIA", "MIL", "MILS":
		return "MILLENNIUM"
	case "CENTURY", "CENTURIES", "C", "CENT", "CENTS":
		return "CENTURY"
	case "DECADE", "DECADES", "DEC", "DECS":
		return "DECADE"
	case "YEAR", "YEARS", "Y", "YY", "YYY", "YYYY", "YR", "YRS":
		if strings.EqualFold(word, "y") && from == dSQLServer {
			return "DAY"
		}
		return "YEAR"
	case "QUARTER", "QUARTERS", "Q", "QQ", "QTR", "QTRS":
		return "QUARTER"
	case "MONTH", "MONTHS", "MM", "MON", "MONS":
		return "MONTH"
	case "M":
		if from == dSQLServer {
			return "MONTH"
		}
		return "MINUTE"
	case "WEEK", "WEEKS", "W", "WK", "WKS", "WW", "WEEKOFYEAR", "WOY", "WY", "WEEKISO", "WEEK_ISO", "WEEKOFYEARISO", "WEEKOFYEAR_ISO":
		if strings.EqualFold(word, "w") && from == dSQLServer {
			return "DAY"
		}
		return "WEEK"
	case "DAY", "DAYS", "D", "DD", "DAYOFMONTH", "DAYOFYEAR", "DOY", "DY", "YD", "YDAY", "WEEKDAY", "DW", "DOW", "DAYOFWEEK", "WEEKDAY_ISO", "DOW_ISO", "DAYOFWEEKISO", "DAYOFWEEK_ISO", "DOWISO":
		return "DAY"
	case "HOUR", "HOURS", "H", "HH", "HR", "HRS":
		return "HOUR"
	case "MINUTE", "MINUTES", "MI", "MIN", "MINS", "N":
		return "MINUTE"
	case "SECOND", "SECONDS", "S", "SS", "SEC", "SECS":
		return "SECOND"
	case "MILLISECOND", "MILLISECONDS", "MS", "MSEC", "MSECS", "MSECOND", "MSECONDS", "MILLISEC", "MILLISECS":
		return "MILLISECOND"
	case "MICROSECOND", "MICROSECONDS", "MCS", "US", "USEC", "USECS", "USECOND", "USECONDS", "MICROSEC", "MICROSECS":
		return "MICROSECOND"
	case "NANOSECOND", "NANOSECONDS", "NS", "NSEC", "NSECS", "NSECOND", "NSECONDS", "NANOSEC", "NANOSECS":
		return "NANOSECOND"
	}
	return ""
}

func (s dateShift) refuse(to keywords.SQLDialect, hint string) (ast.Expression, error) {
	return nil, &UnsupportedConstructError{Construct: s.construct, Pos: s.pos, Target: to, Hint: hint}
}

func (s dateShift) write(to keywords.SQLDialect) (ast.Expression, error) {
	if _, iv := withoutParens(s.base).(*ast.IntervalExpression); iv {
		return s.refuse(to, "supply a date as the base of the interval shift")
	}
	if _, ok := stringLiteral(withoutParens(s.base)); ok {
		// MySQL can return text for a string argument.
		// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_date-add
		return s.refuse(to, "write CAST('...' AS DATE) for a date or use an explicit timestamp")
	}
	if s.unit == "" || s.amount == nil {
		return s.refuse(to, "only one unit and a whole number or expression are supported")
	}
	amount := withoutParens(s.amount)
	sign := int64(1)
	if u, ok := amount.(*ast.UnaryExpression); ok && (u.Operator == ast.Minus || u.Operator == ast.Plus) {
		if u.Operator == ast.Minus {
			sign = -1
		}
		amount = withoutParens(u.Expr)
	}
	scale := int64(1)
	switch {
	case s.unit == "MILLENNIUM":
		scale, s.unit = 1000, "YEAR"
	case s.unit == "CENTURY":
		scale, s.unit = 100, "YEAR"
	case s.unit == "DECADE":
		scale, s.unit = 10, "YEAR"
	case s.unit == "WEEK" && (to == dOracle || to == dSQLite):
		scale, s.unit = 7, "DAY"
	case s.unit == "QUARTER" && (to == dPostgres || to == dRedshift || to == dSnowflake):
		// PostgreSQL interval input has months but no quarters.
		// https://www.postgresql.org/docs/17/datatype-datetime.html#DATATYPE-INTERVAL-INPUT
		scale, s.unit = 3, "MONTH"
	case s.unit == "MILLISECOND" && mysqlFamily(to):
		scale, s.unit = 1000, "MICROSECOND"
	case s.unit == "NANOSECOND" && to != dClickHouse && to != dSnowflake:
		return s.refuse(to, "use a unit the target can represent without rounding")
	}
	// SQL Server truncates a fractional DATEADD number. Other engines
	// can preserve the fraction or round it to the nearest whole unit.
	// https://learn.microsoft.com/en-us/sql/t-sql/functions/dateadd-transact-sql
	var num string
	if l, ok := amount.(*ast.LiteralValue); ok && l.Type != "placeholder" && l.Type != "null" {
		n, err := strconv.ParseInt(literalText(l), 10, 64)
		if err != nil || isStringLiteral(l) || n > math.MaxInt64/scale || n < -math.MaxInt64/scale {
			return s.refuse(to, "use a whole number of interval units without rounding")
		}
		n *= sign * scale
		if n < 0 && mysqlFamily(to) {
			n, s.subtract = -n, !s.subtract
		}
		num = strconv.FormatInt(n, 10)
		s.amount = intLiteral(num)
	} else if scale != 1 {
		s.amount = &ast.BinaryExpression{Left: paren(s.amount), Operator: "*", Right: numberLiteral(int(scale))}
	}
	op := "+"
	if s.subtract {
		op = "-"
	}
	var delta ast.Expression
	switch to {
	case dBigQuery:
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/datetime_functions#datetime_add
		name := "DATETIME_ADD"
		if s.subtract {
			name = "DATETIME_SUB"
		}
		return call(name, call("DATETIME", s.base), &ast.IntervalExpression{Unit: s.unit, ValueExpr: s.amount}), nil
	case dMySQL, dMariaDB, dClickHouse:
		// https://dev.mysql.com/doc/refman/8.4/en/expressions.html#temporal-intervals
		// https://mariadb.com/kb/en/date_add/
		// https://clickhouse.com/docs/sql-reference/operators#interval
		if _, binary := s.amount.(*ast.BinaryExpression); binary {
			s.amount = paren(s.amount)
		}
		delta = &ast.IntervalExpression{Unit: s.unit, ValueExpr: s.amount}
		if mysqlFamily(to) {
			name := "DATE_ADD"
			if s.subtract {
				name = "DATE_SUB"
			}
			return call(name, s.base, delta), nil
		}
	case dOracle:
		// A month interval can raise ORA-01839. ADD_MONTHS instead preserves
		// the last day of the month, even for a longer destination month.
		// https://docs.oracle.com/en/database/oracle/oracle-database/26/sqlrf/ADD_MONTHS.html
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/NUMTODSINTERVAL.html
		if s.firstOfMonth && (s.unit == "MONTH" || s.unit == "YEAR") {
			// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/NUMTOYMINTERVAL.html
			delta = call("NUMTOYMINTERVAL", s.amount, stringLiteralOf(s.unit))
			break
		}
		switch s.unit {
		case "DAY", "HOUR", "MINUTE", "SECOND":
			delta = call("NUMTODSINTERVAL", s.amount, stringLiteralOf(s.unit))
		default:
			return s.refuse(to, "use days or seconds and specify how to handle the end of the month")
		}
	case dSQLite:
		return s.sqlite(num)
	case dPostgres, dRedshift, dSnowflake, dSQLServer:
		// https://www.postgresql.org/docs/17/functions-datetime.html
		// https://docs.snowflake.com/en/sql-reference/functions/dateadd
		// https://docs.aws.amazon.com/redshift/latest/dg/r_DATEADD_function.html
		// A SQL Server date has no subday fields. Start at midnight
		// before asking DATEADD for a timestamp.
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/dateadd-transact-sql
		if to == dSQLServer && bareDateWord(s.base, "CURRENT_DATE") {
			switch s.unit {
			case "HOUR", "MINUTE", "SECOND", "MILLISECOND", "MICROSECOND":
				s.base = &ast.CastExpression{Expr: s.base, Type: "DATETIME2"}
			}
		}
		if to == dSQLServer || num == "" && to != dPostgres {
			if s.subtract {
				s.amount = negativeAmount(s.amount, num)
			}
			return call("DATEADD", &ast.Identifier{Name: strings.ToLower(s.unit)}, s.amount, s.base), nil
		}
		if num != "" {
			delta = &ast.IntervalExpression{Value: num + " " + s.unit}
		} else {
			delta = &ast.BinaryExpression{Left: paren(withoutParens(s.amount)), Operator: "*", Right: &ast.IntervalExpression{Value: "1 " + s.unit}}
		}
	}
	if delta == nil {
		return s.refuse(to, "use the target's date arithmetic functions")
	}
	return &ast.BinaryExpression{Left: s.base, Operator: op, Right: delta}, nil
}

func negativeAmount(e ast.Expression, num string) ast.Expression {
	if num != "" {
		if strings.HasPrefix(num, "-") {
			return intLiteral(num[1:])
		}
		return intLiteral("-" + num)
	}
	return &ast.UnaryExpression{Operator: ast.Minus, Expr: paren(e)}
}

// SQLite's now is UTC. A column may hold text in any format. Month
// and year modifiers roll an invalid day into the next month.
// https://www.sqlite.org/lang_datefunc.html
func (s dateShift) sqlite(num string) (ast.Expression, error) {
	switch s.unit {
	case "DAY", "HOUR", "MINUTE", "SECOND":
	case "MONTH":
		if !s.firstOfMonth {
			return s.refuse(dSQLite, "use a month shift only from the start of a month")
		}
	default:
		return s.refuse(dSQLite, "use whole days or seconds because SQLite rolls invalid dates forward")
	}
	var clock string
	switch x := withoutParens(s.base).(type) {
	case *ast.Identifier:
		if x.Table == "" && x.QuoteStyle == 0 && !x.Quoted {
			clock = strings.ToUpper(x.Name)
		}
	case *ast.FunctionCall:
		if len(x.Arguments) == 0 && x.NameQuote == 0 {
			clock = strings.ToUpper(x.Name)
		}
	}
	name := "datetime"
	args := []ast.Expression{stringLiteralOf("now")}
	switch clock {
	case "CURRENT_DATE":
		if s.unit == "DAY" {
			name = "date"
		} else {
			args = append(args, stringLiteralOf("start of day"))
		}
	case "CURRENT_TIME":
		if s.unit == "DAY" {
			return s.refuse(dSQLite, "specify a calendar date before adding days to a time")
		}
		name = "time"
	case "CURRENT_TIMESTAMP", "NOW":
	default:
		if !s.typedBase {
			return s.refuse(dSQLite, "use the current date or timestamp because the column's date encoding is unknown")
		}
		args[0] = s.base
	}
	suffix := " " + strings.ToLower(s.unit) + "s"
	var mod ast.Expression
	if num != "" {
		if s.subtract {
			if num[0] == '-' {
				num = num[1:]
			} else {
				num = "-" + num
			}
		}
		if num[0] != '-' {
			num = "+" + num
		}
		mod = stringLiteralOf(num + suffix)
	} else {
		if s.subtract {
			s.amount = negativeAmount(s.amount, "")
		}
		mod = &ast.BinaryExpression{Left: paren(s.amount), Operator: "||", Right: stringLiteralOf(suffix)}
	}
	return call(name, append(args, mod)...), nil
}
