// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

func smallCallsNeeded(words wordSet, sql string, from keywords.SQLDialect) bool {
	if strings.IndexByte(sql, '(') < 0 {
		// UTC_TIMESTAMP and SESSIONTIMEZONE need no parentheses.
		return (mysqlFamily(from) || from == dOracle) && words.has(wordDecode)
	}
	switch from {
	case dSQLite:
		return containsFold(sql, "max") || containsFold(sql, "min")
	case dClickHouse:
		return words.has(wordIf | wordClickHouse)
	case dOracle, dSnowflake, dRedshift, dSQLServer, dMySQL, dMariaDB:
		return words.has(wordDecode)
	}
	return false
}

func smallFunction(name string, from keywords.SQLDialect) bool {
	switch name {
	case "NVL2", "DECODE":
		return from == dOracle || from == dSnowflake
	case "DIV0":
		return from == dSnowflake
	case "COUNTIF", "SUMIF", "MINIF", "MAXIF", "AVGIF":
		return from == dClickHouse
	case "MAX", "MIN":
		return from == dSQLite
	case "NEWID", "CHARINDEX", "CONVERT", "TRY_CONVERT", "DB_NAME":
		return from == dSQLServer
	case "DATABASE", "SCHEMA", "UTC_TIMESTAMP", "UTC_DATE", "UTC_TIME", "CONVERT_TZ":
		return mysqlFamily(from)
	case "MEDIAN":
		return mysqlFamily(from) || from == dOracle || from == dSnowflake || from == dRedshift || from == dClickHouse
	case "LAST_DAY":
		// Oracle is not listed: LAST_DAY keeps the time of day there (hazards.go).
		return mysqlFamily(from) || from == dSnowflake || from == dRedshift || from == dClickHouse
	case "SYS_EXTRACT_UTC", "FROM_TZ", "NEW_TIME", "TZ_OFFSET":
		return from == dOracle
	}
	return fieldFunction(name, from)
}

func translateSmall(f *ast.FunctionCall, name string, from, to keywords.SQLDialect) (ast.Expression, error) {
	a := f.Arguments
	if (name == "MAX" || name == "MIN") && len(a) <= 1 {
		return f, nil
	}
	if name == "MEDIAN" {
		return translateMedian(f, from, to)
	}
	if f.Filter != nil || f.Distinct || len(f.OrderBy)+len(f.WithinGroup)+len(f.Parameters) > 0 || f.Over != nil && name != "COUNTIF" && name != "SUMIF" {
		return nil, dateFormatError(f, to, "use a plain call without aggregate modifiers")
	}
	// Oracle treats a zero-length string as NULL, including in result arms.
	// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Nulls.html
	if (name == "NVL2" || name == "DECODE") && (from == dOracle || to == dOracle) {
		for i, arg := range a {
			if isString(withoutParens(arg), "") {
				if to == dOracle {
					return nil, dateFormatError(f, to, "an empty string would become NULL in Oracle")
				}
				a[i] = &ast.LiteralValue{Type: "null"}
			}
		}
	}
	if mysqlFamily(from) && !mysqlFamily(to) {
		if err := offsetText(f, to); err != nil {
			return nil, err
		}
	}
	if fieldFunction(name, from) {
		return translateField(f, name, from, to)
	}
	switch name {
	case "NVL2":
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/NVL2.html
		// https://docs.snowflake.com/en/sql-reference/functions/nvl2
		if len(a) == 3 {
			return caseWhen(nullTest(a[0], true), a[1], a[2]), nil
		}
	case "DECODE":
		if len(a) >= 3 {
			return decodeCase(f, from, to)
		}
	case "DIV0":
		// DIV0 returns zero only when the divisor is zero. NULL stays NULL.
		// https://docs.snowflake.com/en/sql-reference/functions/div0
		if len(a) == 2 {
			b, ok := repeatCopy(a[1])
			if !ok {
				return nil, dateFormatError(f, to, "use a divisor that can be evaluated twice")
			}
			var quotient ast.Expression = opExpr(operandOf(a[0]), "/", operandOf(a[1]))
			if rules.SlashTruncates(to) {
				quotient = rules.PromoteDividend(opExpr(operandOf(a[0]), "/", operandOf(a[1])))
			}
			return caseWhen(opExpr(operandOf(b), "=", numberLiteral(0)), numberLiteral(0), quotient), nil
		}
	case "SUMIF", "COUNTIF":
		// The If combinator returns the aggregate's default on empty input.
		// https://clickhouse.com/docs/sql-reference/aggregate-functions/combinators#-if
		if name == "COUNTIF" && len(a) == 1 {
			f.Name = "COUNT"
			f.Arguments = []ast.Expression{caseWhen(a[0], numberLiteral(1), nil)}
			return f, nil
		}
		// Over no rows sumIf gives 0 for a plain column and NULL for a
		// Nullable one, so the value must show which it is.
		if name == "SUMIF" && len(a) == 2 && !neverNull(a[0], false) {
			return nil, &UnsupportedConstructError{Construct: "ClickHouse " + f.Name + "()", Target: to, Pos: f.Pos,
				Hint: "write SUM(CASE WHEN ... THEN x END), inside COALESCE(..., 0) if the column is not Nullable"}
		}
		if name == "SUMIF" && len(a) == 2 {
			f.Name = "SUM"
			f.Arguments = []ast.Expression{caseWhen(a[1], a[0], nil)}
			return call("COALESCE", f, numberLiteral(0)), nil
		}
	case "MINIF", "MAXIF", "AVGIF":
		// The default for minIf and maxIf depends on nullability. avgIf
		// returns NaN on empty input.
		// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/avg
		return nil, &UnsupportedConstructError{Construct: "ClickHouse " + f.Name + "()", Target: to, Pos: f.Pos, Hint: "give an empty-input result for the conditional aggregate"}
	case "MAX", "MIN":
		return sqliteExtreme(f, name, to)
	case "LAST_DAY":
		return lastDay(f, to)
	case "NEWID":
		if len(a) == 0 {
			return newUUID(f, to)
		}
	case "CHARINDEX":
		return charIndex(f, to)
	case "CONVERT", "TRY_CONVERT":
		return serverConvert(f, name == "TRY_CONVERT", to)
	case "UTC_TIMESTAMP", "UTC_DATE", "UTC_TIME", "CONVERT_TZ", "SYS_EXTRACT_UTC", "FROM_TZ", "NEW_TIME", "TZ_OFFSET":
		return translateZone(f, name, from, to)
	case "DB_NAME", "DATABASE", "SCHEMA":
		if len(a) == 0 {
			return databaseName(f, from, to)
		}
	}
	return nil, dateFormatError(f, to, "check the number and types of the arguments")
}

func nullTest(x ast.Expression, not bool) ast.Expression {
	return &ast.BinaryExpression{Left: rules.IsNullOperand(x), Operator: "IS NULL", Not: not, Right: &ast.LiteralValue{Type: "null"}}
}

// DECODE considers two nulls equal. A literal key needs only one test.
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/DECODE.html
// https://docs.snowflake.com/en/sql-reference/functions/decode
func decodeCase(f *ast.FunctionCall, from, to keywords.SQLDialect) (ast.Expression, error) {
	a := f.Arguments
	c := &ast.CaseExpression{Pos: f.Pos}
	if len(a)%2 == 0 {
		c.ElseClause = a[len(a)-1]
		a = a[:len(a)-1]
	}
	refuse := func() (ast.Expression, error) {
		return nil, dateFormatError(f, to, "use repeatable values for repeated comparisons and NULL checks")
	}
	for i := 1; i < len(a); i += 2 {
		x, k := a[0], a[i]
		if i > 1 {
			var ok bool
			x, ok = repeatCopy(x)
			if !ok {
				return refuse()
			}
		}
		var cond ast.Expression
		l, _ := withoutParens(k).(*ast.LiteralValue)
		if l != nil && l.Type == "null" {
			cond = nullTest(x, false)
		} else {
			cond = opExpr(operandOf(x), "=", operandOf(k))
			if !neverNull(k, from == dOracle) && !neverNull(x, from == dOracle) {
				x2, ok1 := repeatCopy(x)
				k2, ok2 := repeatCopy(k)
				if !ok1 || !ok2 {
					return refuse()
				}
				both := opExpr(nullTest(x2, false), "AND", nullTest(k2, false))
				cond = paren(opExpr(cond, "OR", paren(both)))
			}
		}
		c.WhenClauses = append(c.WhenClauses, ast.WhenClause{Condition: cond, Result: a[i+1]})
	}
	return c, nil
}

// SQLite's scalar min and max propagate NULL. The unary aggregates are
// different functions. SQL Server before 2022 has no GREATEST or LEAST.
// https://www.sqlite.org/lang_corefunc.html#max_scalar
// https://learn.microsoft.com/en-us/sql/t-sql/functions/logical-functions-greatest-transact-sql
// https://clickhouse.com/docs/sql-reference/functions/conditional-functions#greatest
func sqliteExtreme(f *ast.FunctionCall, name string, to keywords.SQLDialect) (ast.Expression, error) {
	a := f.Arguments
	fn, comparison := "GREATEST", ">="
	if name == "MIN" {
		fn, comparison = "LEAST", "<="
	}
	var value ast.Expression = call(fn, a...)
	if mysqlFamily(to) || to == dSnowflake || to == dBigQuery {
		return value, nil
	}
	if to == dClickHouse {
		value = call(strings.ToLower(fn), a...)
	}
	nullable := false
	for _, arg := range a {
		if !repeatable(arg) || tooLargeToRepeat(arg) || len(a) > maxExtremeArgs || to == dOracle && isString(arg, "") {
			return nil, dateFormatError(f, to, "use at most eight repeatable values with matching NULL semantics")
		}
		nullable = nullable || !neverNull(arg, false)
	}
	if to == dSQLServer {
		if len(a) != 2 {
			return nil, dateFormatError(f, to, "compare two repeatable arguments at a time")
		}
		left, ok1 := cloneExpression(a[0])
		right, ok2 := cloneExpression(a[1])
		if !ok1 || !ok2 {
			return nil, dateFormatError(f, to, "supply two repeatable arguments")
		}
		value = caseWhen(opExpr(operandOf(left), comparison, operandOf(right)), a[0], a[1])
	}
	if !nullable {
		return value, nil
	}
	return nullIfAnyNull(f, value, to)
}

// https://learn.microsoft.com/en-us/sql/t-sql/functions/newid-transact-sql
func newUUID(f *ast.FunctionCall, to keywords.SQLDialect) (ast.Expression, error) {
	switch to {
	case dPostgres:
		// https://www.postgresql.org/docs/13/functions-uuid.html
		return call("gen_random_uuid"), nil
	case dMySQL, dMariaDB:
		// https://dev.mysql.com/doc/refman/8.4/en/miscellaneous-functions.html#function_uuid
		// https://mariadb.com/kb/en/uuid/
		return call("UUID"), nil
	case dSnowflake:
		// https://docs.snowflake.com/en/sql-reference/functions/uuid_string
		return call("UUID_STRING"), nil
	case dClickHouse:
		// https://clickhouse.com/docs/sql-reference/functions/uuid-functions#generateUUIDv4
		return call("generateUUIDv4"), nil
	case dBigQuery:
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/uuid_functions
		return call("GENERATE_UUID"), nil
	case dOracle, dSQLite:
		// Keep the target refusal alongside the other SQL Server hazards.
		return f, nil
	}
	return nil, dateFormatError(f, to, "generate a UUID in the application")
}

// SQL Server starts at the first character for a nonpositive start.
// Other functions also differ for an empty needle.
// https://learn.microsoft.com/en-us/sql/t-sql/functions/charindex-transact-sql
// https://dev.mysql.com/doc/refman/8.4/en/string-functions.html#function_locate
// https://mariadb.com/kb/en/locate/
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/INSTR.html
// https://docs.snowflake.com/en/sql-reference/functions/position
// https://clickhouse.com/docs/sql-reference/functions/string-search-functions#positionUTF8
// https://cloud.google.com/bigquery/docs/reference/standard-sql/string_functions#instr
// https://www.postgresql.org/docs/current/functions-string.html
// https://www.sqlite.org/lang_corefunc.html#instr
func charIndex(f *ast.FunctionCall, to keywords.SQLDialect) (ast.Expression, error) {
	a := f.Arguments
	if (len(a) != 2 && len(a) != 3) || !nonEmptyString(a[0]) {
		return nil, dateFormatError(f, to, "use a nonempty literal search string")
	}
	needle, s := a[0], a[1]
	if len(a) == 3 {
		start, literal := intValue(a[2])
		if !literal {
			copyStart, ok := repeatCopy(a[2])
			if !ok || isStringLiteral(a[2]) || numberExpression(a[2]) {
				return nil, dateFormatError(f, to, "supply a repeatable integer start position")
			}
			a[2] = caseWhen(opExpr(operandOf(copyStart), "<", numberLiteral(1)), numberLiteral(1), a[2])
		}
		if literal && start <= 1 {
			a = a[:2]
		} else if to == dPostgres || to == dRedshift || to == dSQLite {
			// The position in a suffix needs an offset only for a match.
			sub := call("SUBSTR", s, a[2])
			var pos ast.Expression = &ast.PositionExpression{Substr: needle, Str: sub}
			if to == dSQLite {
				pos = call("INSTR", sub, needle)
			}
			p, ok := repeatCopy(pos)
			if !ok {
				return nil, dateFormatError(f, to, "use a repeatable string for a suffix search")
			}
			offset := numberLiteral(start - 1)
			if !literal {
				copyStart, ok := cloneExpression(a[2])
				if !ok {
					return nil, dateFormatError(f, to, "supply a repeatable integer start position")
				}
				offset = paren(opExpr(copyStart, "-", numberLiteral(1)))
			}
			return caseWhen(opExpr(p, "=", numberLiteral(0)), numberLiteral(0), opExpr(pos, "+", offset)), nil
		}
	}
	switch to {
	case dMySQL, dMariaDB:
		return call("LOCATE", a...), nil
	case dSnowflake:
		return call("POSITION", a...), nil
	case dClickHouse:
		if len(a) == 3 {
			if _, literal := intValue(a[2]); !literal {
				a[2] = call("toUInt64", a[2])
			}
		}
		return call("positionUTF8", append([]ast.Expression{s, needle}, a[2:]...)...), nil
	case dBigQuery, dOracle, dSQLite:
		return call("INSTR", append([]ast.Expression{s, needle}, a[2:]...)...), nil
	}
	return &ast.PositionExpression{Substr: needle, Str: s}, nil
}

// DB_NAME without an argument names the current database. MySQL can
// have no default database, in which case DATABASE and SCHEMA return NULL.
// https://learn.microsoft.com/en-us/sql/t-sql/functions/db-name-transact-sql
// https://dev.mysql.com/doc/refman/8.4/en/information-functions.html#function_database
// https://mariadb.com/kb/en/database/
// https://www.postgresql.org/docs/current/functions-info.html
// https://docs.snowflake.com/en/sql-reference/functions/current_database
// https://docs.aws.amazon.com/redshift/latest/dg/r_CURRENT_DATABASE.html
// https://clickhouse.com/docs/sql-reference/functions/other-functions#currentDatabase
func databaseName(f *ast.FunctionCall, from, to keywords.SQLDialect) (ast.Expression, error) {
	if mysqlFamily(from) {
		if mysqlFamily(to) {
			return f, nil
		}
		return nil, dateFormatError(f, to, "specify the default database when there is no selected database")
	}
	switch to {
	case dPostgres, dSnowflake, dRedshift:
		return call("CURRENT_DATABASE"), nil
	case dClickHouse:
		return call("currentDatabase"), nil
	case dMySQL, dMariaDB:
		return call("DATABASE"), nil
	}
	return nil, dateFormatError(f, to, "use a target with a current database")
}

// SQL Server parses a type in the first argument of CONVERT. Rebuild only
// known type names with numeric parameters, then let the cast rules run.
// https://learn.microsoft.com/en-us/sql/t-sql/functions/cast-and-convert-transact-sql
func convertType(e ast.Expression) string {
	var name string
	var args []ast.Expression
	switch t := e.(type) {
	case *ast.Identifier:
		if t.Table != "" || t.Quoted || t.QuoteStyle != 0 {
			return ""
		}
		name = t.Name
	case *ast.FunctionCall:
		if t.NameQuote != 0 || len(t.Arguments) < 1 || len(t.Arguments) > 2 {
			return ""
		}
		name, args = t.Name, t.Arguments
	default:
		return ""
	}
	name = strings.ToUpper(name)
	switch name {
	case "CHAR", "VARCHAR", "NCHAR", "NVARCHAR", "VARBINARY", "BINARY":
		// The default width in CAST and CONVERT is 30.
		if len(args) == 0 {
			return name + "(30)"
		}
		if len(args) == 1 && bareDateWord(args[0], "MAX") {
			return name + "(MAX)"
		}
	case "DECIMAL", "NUMERIC", "DEC":
	case "DATETIME2", "DATETIMEOFFSET", "TIME", "FLOAT":
	case "INT", "INTEGER", "SMALLINT", "TINYINT", "BIGINT", "BIT", "REAL", "MONEY", "SMALLMONEY", "DATE", "DATETIME", "SMALLDATETIME", "UNIQUEIDENTIFIER":
		if len(args) != 0 {
			return ""
		}
	default:
		return ""
	}
	if len(args) == 0 {
		return name
	}
	if len(args) > 1 && name != "DECIMAL" && name != "DEC" && name != "NUMERIC" {
		return ""
	}
	var params []string
	for _, arg := range args {
		n, ok := intValue(arg)
		if !ok || n < 0 {
			return ""
		}
		params = append(params, strconv.Itoa(n))
	}
	return name + "(" + strings.Join(params, ", ") + ")"
}

func serverConvert(f *ast.FunctionCall, try bool, to keywords.SQLDialect) (ast.Expression, error) {
	a := f.Arguments
	if len(a) != 2 && len(a) != 3 {
		return nil, dateFormatError(f, to, "provide a type, value and optional style")
	}
	typ := convertType(a[0])
	if typ == "" {
		return nil, dateFormatError(f, to, "use a supported SQL Server type with literal parameters")
	}
	if try {
		if len(a) != 2 || !canTryCast(a[1], to) {
			return nil, &UnsupportedConstructError{Construct: "SQL Server TRY_CONVERT", Pos: f.Pos, Target: to, Hint: "use an unstyled text conversion in Snowflake or SAFE_CAST in BigQuery"}
		}
		return &ast.CastExpression{Expr: a[1], Type: typ, Try: to == dSnowflake, Safe: to == dBigQuery}, nil
	}
	if len(a) == 2 {
		return castAs(a[1], typ), nil
	}
	style, ok := intValue(a[2])
	if ok && charType(typ) {
		if out := convertDateStyle(typ, a[1], style, to); out != nil {
			return out, nil
		}
	}
	err := dateFormatError(f, to, "use an exact character width and a supported date style")
	if ok {
		err.Construct += " style " + strconv.Itoa(style)
	}
	return nil, err
}

// Snowflake TRY_CAST accepts only strings. BigQuery spells it SAFE_CAST.
// https://docs.snowflake.com/en/sql-reference/functions/try_cast
// https://cloud.google.com/bigquery/docs/reference/standard-sql/conversion_functions#safe_cast
func canTryCast(x ast.Expression, to keywords.SQLDialect) bool {
	x = withoutParens(x)
	return to == dBigQuery || to == dSnowflake && (isStringLiteral(x) || isStringTyped(x))
}

func serverTryCast(x *ast.CastExpression, to keywords.SQLDialect, stmt ast.Statement) (ast.Expression, error) {
	if !canTryCast(x.Expr, to) {
		pos := firstLocated([]ast.Expression{x.Expr})
		if s, ok := stmt.(*ast.SelectStatement); ok && pos.Line == 0 {
			pos = s.Pos
		}
		return nil, &UnsupportedConstructError{Construct: "TRY_CAST", Pos: pos, Target: to, Hint: "use a text expression in Snowflake or SAFE_CAST in BigQuery"}
	}
	x.Try, x.Safe = to == dSnowflake, to == dBigQuery
	return x, nil
}

// Style 126 omits a zero fractional part. Style 121 and 126 can include
// more than three digits for datetime2. Limit the result to the requested
// width rather than silently emitting a wider fractional field.
// https://learn.microsoft.com/en-us/sql/t-sql/functions/cast-and-convert-transact-sql
func convertDateStyle(typ string, x ast.Expression, style int, to keywords.SQLDialect) ast.Expression {
	base, width := typeName(typ)
	size, _ := strconv.Atoi(width)
	fixed := base == "CHAR" || base == "NCHAR"
	pattern, n := "%Y-%m-%d", 10
	switch style {
	case 23:
	case 112:
		pattern, n = "%Y%m%d", 8
	case 120:
		pattern, n = "%Y-%m-%d %H:%i:%s", 19
	case 121, 126:
		sep := " "
		if style == 126 {
			sep = "T"
		}
		pattern, n = pattern+sep+"%H:%i:%s", 19
		if size > 19 || width == "MAX" {
			if size != 23 {
				return nil
			}
			n = 23
		}
	default:
		return nil
	}
	if width != "MAX" && (size < n || fixed && size != n) {
		return nil
	}
	formatted := func(value ast.Expression, ms bool) ast.Expression {
		// The shared format table supplies the date and time fields.
		parts, _, ok := parseDateFormat(pattern, dMySQL)
		if !ok {
			return nil
		}
		out, ok := renderDateFormat(parts, to)
		if !ok {
			return nil
		}
		if to == dBigQuery {
			// https://cloud.google.com/bigquery/docs/reference/standard-sql/format-elements
			out = strings.ReplaceAll(pattern, "%i", "%M")
			sec := "%S"
			if ms {
				sec = "%E3S"
			}
			return call("FORMAT_DATETIME", stringLiteralOf(strings.ReplaceAll(out, "%s", sec)), value)
		}
		switch to {
		case dSQLite:
			// SQLite %f includes the seconds before the decimal point.
			// https://www.sqlite.org/lang_datefunc.html
			if ms {
				out = strings.TrimSuffix(out, "%S") + "%f"
			}
			return call("strftime", stringLiteralOf(out), value)
		case dMySQL, dMariaDB, dClickHouse:
			fn := "DATE_FORMAT"
			if to == dClickHouse {
				fn = "formatDateTime"
			}
			if ms {
				// MySQL and ClickHouse 25.1 or later write six digits.
				// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_date-format
				// https://mariadb.com/kb/en/date_format/
				// https://clickhouse.com/docs/sql-reference/functions/date-time-functions#formatDateTime
				return call("LEFT", call(fn, value, stringLiteralOf(out+".%f")), numberLiteral(23))
			}
			return call(fn, value, stringLiteralOf(out))
		default:
			if ms {
				// https://www.postgresql.org/docs/current/functions-formatting.html
				// https://docs.aws.amazon.com/redshift/latest/dg/r_FORMAT_strings.html
				// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Format-Models.html
				// https://docs.snowflake.com/en/sql-reference/date-time-input-output
				if to == dOracle || to == dSnowflake {
					out += ".FF3"
				} else {
					out += ".MS"
				}
			}
			return call("TO_CHAR", value, stringLiteralOf(out))
		}
	}
	full := formatted(x, n == 23)
	if style != 126 || n != 23 {
		return full
	}
	if fixed || !repeatable(x) || tooLargeToRepeat(x) {
		return nil
	}
	second, ok := cloneExpression(x)
	if !ok {
		return nil
	}
	third, ok := cloneExpression(x)
	if !ok {
		return nil
	}
	suffix := call("SUBSTR", formatted(second, true), numberLiteral(20), numberLiteral(4))
	return caseWhen(opExpr(suffix, "=", stringLiteralOf(".000")), formatted(third, false), full)
}
