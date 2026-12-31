// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Integer display widths do not constrain the value. ZEROFILL also implies
// UNSIGNED and must reach the existing modifier checks intact.
// https://dev.mysql.com/doc/refman/8.4/en/numeric-type-attributes.html
// https://mariadb.com/docs/server/reference/data-types/numeric-data-types/int
func dumpInteger(typ, word, arg string, to keywords.SQLDialect) string {
	base, modifier, _ := strings.Cut(word, " ")
	if !isMySQLIntegerWidthType(base) || modifier != "" && modifier != "SIGNED" && modifier != "UNSIGNED" {
		return typ
	}
	if _, err := strconv.ParseUint(arg, 10, 8); err != nil {
		return typ
	}
	if base == "TINYINT" && modifier == "" {
		if arg == "1" {
			switch to {
			case keywords.DialectPostgreSQL:
				return "BOOLEAN"
			case keywords.DialectSQLServer:
				return "BIT"
			case keywords.DialectOracle:
				return "NUMBER(1)"
			}
		}
		// SQL Server TINYINT cannot store a negative MySQL TINYINT.
		// https://learn.microsoft.com/en-us/sql/t-sql/data-types/int-bigint-smallint-and-tinyint-transact-sql
		if to == keywords.DialectSQLServer {
			return "SMALLINT"
		}
	}
	before, _, _ := strings.Cut(typ, "(")
	return strings.TrimSpace(before) + typ[strings.LastIndexByte(typ, ')')+1:]
}

// MySQLDumpExpression returns a replacement for a MySQL or MariaDB expression.
// A refusal supplies the source construct and a hint for the caller to report.
func MySQLDumpExpression(e ast.Expression, to keywords.SQLDialect, condition func(ast.Expression) bool, sql string, lines []int) (ast.Expression, string, string) {
	switch x := e.(type) {
	case *ast.CastExpression:
		if !x.TypeAsString && (strings.EqualFold(x.Type, "SIGNED") || strings.EqualFold(x.Type, "SIGNED INTEGER")) {
			return signedCast(x.Expr, to, "CAST AS SIGNED")
		}
	case *ast.FunctionCall:
		if x.NameQuote != 0 || x.Over != nil || x.Filter != nil || x.Distinct || len(x.Parameters)+len(x.OrderBy)+len(x.WithinGroup) != 0 {
			break
		}
		name := strings.ToUpper(x.Name)
		switch name {
		case "CONVERT", "IF", "IFNULL", "TIMESTAMPDIFF", "LOCATE", "INSTR":
		default:
			return e, "", ""
		}
		// Retargeting can drop optional backticks before the call rules run.
		if l := x.Pos.Line; l > 0 && l <= len(lines) && x.Pos.Column > 0 {
			if off := lines[l-1] + x.Pos.Column - 1; off < len(sql) && sql[off] == '`' {
				x.NameQuote = ast.QuotedName('`')
				break
			}
		}
		args := x.Arguments
		// Oracle cannot distinguish the empty string from NULL.
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Nulls.html
		if to == keywords.DialectOracle && (name == "IF" || name == "IFNULL" || name == "INSTR" || name == "LOCATE") {
			for _, arg := range args {
				if text, ok := stringLiteral(unparen(arg)); ok && text == "" {
					return nil, name + "()", "handle the empty string explicitly because Oracle reads it as NULL"
				}
			}
		}
		switch name {
		case "CONVERT":
			if len(args) == 2 {
				id, ok := args[1].(*ast.Identifier)
				if ok && id.Table == "" && !id.Quoted && !id.Quotes.Part(0) {
					if strings.EqualFold(id.Name, "SIGNED") {
						return signedCast(args[0], to, "CONVERT to SIGNED")
					}
					if strings.EqualFold(id.Name, "UNSIGNED") {
						return nil, "CONVERT to UNSIGNED", "use a wider integer type and check for negative values"
					}
				}
			}
		case "IFNULL":
			// ClickHouse spells the function with a capital N.
			// https://clickhouse.com/docs/sql-reference/functions/functions-for-nulls#ifNull
			if to == keywords.DialectClickHouse {
				x.Name = "ifNull"
			}
		case "TIMESTAMPDIFF":
			// MySQL counts complete units, including the day and time when
			// comparing months. A count of calendar boundaries can differ.
			// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_timestampdiff
			// https://learn.microsoft.com/en-us/sql/t-sql/functions/datediff-transact-sql
			return nil, "TIMESTAMPDIFF()", "compute whole elapsed units including the time of day, since DATEDIFF counts the unit boundaries crossed"
		case "IF":
			if len(args) == 3 {
				if _, text := stringLiteral(unparen(args[0])); text {
					return nil, "IF()", "compare the text explicitly or supply a numeric condition"
				}
				return mysqlIf(x, to, condition), "", ""
			}
		case "LOCATE", "INSTR":
			return mysqlSearch(x, to)
		}
	}
	return e, "", ""
}

// SIGNED produces a signed 64-bit integer. Numeric fractions round, but
// strings use the leading integer, including zero for an empty prefix.
// https://dev.mysql.com/doc/refman/8.4/en/cast-functions.html#function_cast
// https://mariadb.com/docs/server/reference/sql-functions/string-functions/cast
// https://www.sqlite.org/lang_expr.html#castexpr
// https://learn.microsoft.com/en-us/sql/t-sql/functions/cast-and-convert-transact-sql
// https://clickhouse.com/docs/sql-reference/functions/type-conversion-functions#toInt64OrZero
// https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/conversion_functions#cast_as_int64
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Data-Types.html
// https://www.postgresql.org/docs/current/datatype-numeric.html
func signedCast(e ast.Expression, to keywords.SQLDialect, construct string) (ast.Expression, string, string) {
	typ := "BIGINT"
	switch to {
	case keywords.DialectOracle:
		typ = "NUMBER(19)"
	case keywords.DialectSQLite:
		typ = "INTEGER"
	case keywords.DialectClickHouse:
		typ = "Int64"
	case keywords.DialectBigQuery:
		typ = "INT64"
	}
	const rangeHint = "supply a value within the signed 64-bit integer range"
	if text, ok := stringLiteral(unparen(e)); ok {
		prefix := integerPrefix(text)
		if _, err := strconv.ParseInt(prefix, 10, 64); err != nil {
			return nil, construct, rangeHint
		}
		if !integerText(e) || prefix != strings.TrimSpace(text) {
			switch to {
			case keywords.DialectClickHouse:
				return nil, construct, "supply a whole number or explicitly parse the integer prefix before using toInt64OrZero"
			case keywords.DialectOracle, keywords.DialectSnowflake, keywords.DialectBigQuery, keywords.DialectRedshift:
				// Oracle treats the empty string as NULL. Casting decimal
				// text to NUMBER would round instead of reading its prefix.
				// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Nulls.html
				e = strLit(prefix)
			}
		} else if to == keywords.DialectClickHouse {
			e = strLit(strings.TrimPrefix(strings.TrimSpace(text), "+"))
		}
	} else if lit, ok := unparen(e).(*ast.LiteralValue); ok && lit.Type == "null" {
		if to == keywords.DialectClickHouse {
			return e, "", ""
		}
	} else if exact, ok := signedLiteral(e, to); !ok {
		return nil, construct, rangeHint
	} else if exact != nil {
		e = exact
	} else if !isIntegerTyped(e) {
		if !dumpNumber(e) {
			return nil, construct, "cast the operand to a numeric type first or extract the integer prefix from text"
		}
		if castTruncatesInteger(to) {
			e = roundSigned(e, to)
		}
	}
	return &ast.CastExpression{Expr: e, Type: typ}, "", ""
}

// signedLiteral checks the range before casting. Round fixed-point literals
// here when floating point could lose digits, ClickHouse would round a tie
// to even or SQL Server ROUND could overflow the literal's precision.
// https://dev.mysql.com/doc/refman/8.4/en/precision-math-rounding.html
// https://clickhouse.com/docs/sql-reference/functions/rounding-functions#round
// https://learn.microsoft.com/en-us/sql/t-sql/functions/round-transact-sql
func signedLiteral(e ast.Expression, to keywords.SQLDialect) (ast.Expression, bool) {
	x := unparen(e)
	negative := false
	if u, ok := x.(*ast.UnaryExpression); ok && (u.Operator == ast.Minus || u.Operator == ast.Plus) {
		negative = u.Operator == ast.Minus
		x = unparen(u.Expr)
	}
	lit, ok := x.(*ast.LiteralValue)
	if !ok || (lit.Type != "int" && lit.Type != "float") {
		return nil, true
	}
	text, _ := lit.Value.(string)
	if strings.ContainsAny(text, "eE") {
		return nil, true
	}
	whole, frac, _ := strings.Cut(text, ".")
	n, err := strconv.ParseUint("0"+whole, 10, 64)
	if err != nil || n > 1<<63 {
		return nil, false
	}
	up := len(frac) > 0 && frac[0] >= '5'
	if up {
		n++
	}
	if n > 1<<63 || n == 1<<63 && !negative {
		return nil, false
	}
	tie := to == keywords.DialectClickHouse && strings.TrimRight(frac, "0") == "5"
	carry := to == keywords.DialectSQLServer && up && strings.Trim(whole, "9") == ""
	if frac == "" || len(text) <= 15 && !tie && !carry {
		return nil, true
	}
	value := strconv.FormatUint(n, 10)
	if negative && n != 0 {
		value = "-" + value
	}
	return &ast.LiteralValue{Value: value, Type: "int"}, true
}

// integerPrefix returns the signed decimal digits MySQL reads from text.
func integerPrefix(text string) string {
	text = strings.TrimSpace(text)
	sign := ""
	if strings.HasPrefix(text, "+") || strings.HasPrefix(text, "-") {
		sign, text = text[:1], text[1:]
	}
	i := 0
	for i < len(text) && text[i] >= '0' && text[i] <= '9' {
		i++
	}
	if i == 0 {
		return "0"
	}
	return sign + text[:i]
}

// SQLite round returns floating point. Keep an integer column exact even
// past 2^53 and let CAST read the integer prefix of a text column directly.
// https://www.sqlite.org/lang_corefunc.html#round
// https://www.sqlite.org/lang_corefunc.html#typeof
func roundSigned(e ast.Expression, to keywords.SQLDialect) ast.Expression {
	rounded := &ast.FunctionCall{Name: "ROUND", Arguments: []ast.Expression{e, intLit(0)}}
	if id, ok := unparen(e).(*ast.Identifier); ok && to == keywords.DialectSQLite {
		test, other := *id, *id
		kind := &ast.FunctionCall{Name: "TYPEOF", Arguments: []ast.Expression{&test}}
		real := &ast.BinaryExpression{Left: kind, Operator: "=", Right: strLit("real")}
		return &ast.CaseExpression{WhenClauses: []ast.WhenClause{{Condition: real, Result: rounded}}, ElseClause: &other}
	}
	return rounded
}

func dumpNumber(e ast.Expression) bool {
	switch x := unparen(e).(type) {
	case *ast.Identifier:
		return true
	case *ast.LiteralValue:
		return x.Type == "float" || x.Type == "int" || x.Type == "null"
	case *ast.UnaryExpression:
		return (x.Operator == ast.Minus || x.Operator == ast.Plus) && dumpNumber(x.Expr)
	case *ast.BinaryExpression:
		switch x.Operator {
		case "+", "-", "*", "/", "%":
			return x.CustomOp == nil && dumpNumber(x.Left) && dumpNumber(x.Right)
		}
	case *ast.CastExpression:
		base, _, _ := splitType(x.Type)
		switch strings.ToUpper(base) {
		case "DECIMAL", "NUMERIC", "REAL", "DOUBLE", "FLOAT", "BIGINT", "INTEGER", "INT", "NUMBER", "INT64":
			return true
		}
	case *ast.FunctionCall:
		if x.NameQuote == 0 {
			switch strings.ToUpper(x.Name) {
			case "ABS", "COUNT", "SUM", "AVG", "ROUND", "FLOOR", "CEIL", "CEILING", "SQRT", "POWER", "MOD":
				return true
			}
		}
	}
	return false
}

// MySQL IF chooses the first branch only for a nonzero, non-NULL condition.
// https://dev.mysql.com/doc/refman/8.4/en/flow-control-functions.html#function_if
// https://docs.snowflake.com/en/sql-reference/functions/iff
// https://cloud.google.com/bigquery/docs/reference/standard-sql/conditional_expressions#if
// https://clickhouse.com/docs/sql-reference/functions/conditional-functions#if
func mysqlIf(f *ast.FunctionCall, to keywords.SQLDialect, predicate func(ast.Expression) bool) ast.Expression {
	a := f.Arguments
	if _, boolean := boolLiteral(unparen(a[0])); !boolean && !predicate(a[0]) {
		a[0] = &ast.BinaryExpression{Left: a[0], Operator: "<>", Right: intLit(0)}
	}
	switch to {
	case keywords.DialectSnowflake:
		f.Name = "IFF"
	case keywords.DialectBigQuery:
		f.Name = "IF"
	case keywords.DialectClickHouse:
		f.Name = "if"
	default:
		return &ast.CaseExpression{WhenClauses: []ast.WhenClause{{Condition: a[0], Result: a[1]}}, ElseClause: a[2], Pos: f.Pos}
	}
	return f
}

// LOCATE reverses the two arguments of INSTR. Both count characters from one.
// SQL Server has separate checks for empty search strings and start positions.
// https://dev.mysql.com/doc/refman/8.4/en/string-functions.html#function_locate
// https://www.postgresql.org/docs/current/functions-string.html
// https://docs.aws.amazon.com/redshift/latest/dg/r_STRPOS.html
// https://docs.snowflake.com/en/sql-reference/functions/position
// https://www.sqlite.org/lang_corefunc.html#instr
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/INSTR.html
// https://cloud.google.com/bigquery/docs/reference/standard-sql/string_functions#instr
// https://clickhouse.com/docs/sql-reference/functions/string-search-functions#positionUTF8
func mysqlSearch(f *ast.FunctionCall, to keywords.SQLDialect) (ast.Expression, string, string) {
	if to == keywords.DialectSQLServer {
		return f, "", ""
	}
	if len(f.Arguments) != 2 {
		return nil, strings.ToUpper(f.Name) + "()", "use a two-argument search or check the starting position explicitly"
	}
	s, needle := f.Arguments[0], f.Arguments[1]
	locate := strings.EqualFold(f.Name, "LOCATE")
	if locate {
		s, needle = needle, s
	}
	switch to {
	case keywords.DialectPostgreSQL, keywords.DialectRedshift, keywords.DialectSnowflake:
		if !locate && to != keywords.DialectSnowflake {
			f.Name = "STRPOS"
		} else {
			f.Name, f.Arguments = "POSITION", []ast.Expression{needle, &ast.KeywordArgument{Keyword: "IN", Value: s}}
		}
	case keywords.DialectClickHouse:
		if locate {
			f.Name, f.Arguments = "positionUTF8", []ast.Expression{s, needle}
		}
	case keywords.DialectOracle, keywords.DialectSQLite, keywords.DialectBigQuery:
		if locate {
			f.Name, f.Arguments = "INSTR", []ast.Expression{s, needle}
		}
	}
	return f, "", ""
}
