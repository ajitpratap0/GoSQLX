// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Type names that two engines both accept, or that would be copied, but that
// mean something else in the target: date and time types, and NUMERIC /
// DECIMAL without a precision.

// TypeError refuses a type that has no exact spelling in the target.
type TypeError struct {
	Construct string
	Reason    string
	Hint      string
}

// Error implements error.
func (e *TypeError) Error() string { return e.Reason }

// TypeErrors holds every type a statement was refused for. The statement was
// rewritten to the end, so that later stages can find what else is refused.
type TypeErrors []*TypeError

// Error implements error.
func (e TypeErrors) Error() string { return e[0].Error() }

// orNil returns nil for an empty list.
func (e TypeErrors) orNil() error {
	if len(e) == 0 {
		return nil
	}
	return e
}

func typeError(typ string, to keywords.SQLDialect, why, hint string) error {
	c := "type " + strings.TrimSpace(typ)
	return &TypeError{Construct: c, Reason: fmt.Sprintf("the %s cannot be transpiled to %s: %s", c, to, why), Hint: hint}
}

// typeWords splits a type such as "timestamp(3) without time zone" into its
// upper-cased words and the text in the parentheses. ok is false for arrays
// and nested types.
func typeWords(t string) (word, arg string, ok bool) {
	if strings.IndexByte(t, '[') >= 0 {
		return "", "", false
	}
	if i := strings.IndexByte(t, '('); i >= 0 {
		j := strings.LastIndexByte(t, ')')
		if j < i {
			return "", "", false
		}
		arg = strings.TrimSpace(t[i+1 : j])
		if strings.IndexByte(arg, '(') >= 0 {
			return "", "", false
		}
		t = t[:i] + " " + t[j+1:]
	}
	return strings.Join(strings.Fields(strings.ToUpper(t)), " "), arg, true
}

// meaningTypeStep rewrites, or refuses, column types, ALTER COLUMN types and
// CAST targets whose name means something else in the target. It reads the
// types as the source wrote them, so it runs before the other type rewrites.
//
// Oracle:     CREATE TABLE t (d DATE)
// PostgreSQL: CREATE TABLE t (d TIMESTAMP(0))
//
// MySQL:      CREATE TABLE t (n DECIMAL, at TIMESTAMP)
// SQL Server: CREATE TABLE t (n DECIMAL(10,0), at DATETIME2(0))
func meaningTypeStep(from, to keywords.SQLDialect) (step, bool) {
	if from == to {
		return step{}, false
	}
	pred := func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ColumnDef, *ast.CastExpression:
			return true
		case *ast.AlterTableOperation:
			return x != nil && x.DataType != ""
		}
		return false
	}
	apply := func(stmt ast.Statement) error {
		var refused TypeErrors
		// refuse records a type error and reports whether err is one.
		refuse := func(err error) bool {
			if err == nil {
				return false
			}
			te, ok := errors.AsType[*TypeError](err)
			if !ok {
				te = &TypeError{Construct: err.Error(), Reason: err.Error()}
			}
			refused = append(refused, te)
			return true
		}
		set := func(t *string, operand ast.Expression) {
			out, err := meaningType(*t, from, to, operand)
			if err == nil && isWarehouse(to) && !sameWarehouseType(out, from, to) {
				out, err = warehouseType(out, from, to, operand != nil)
			}
			if refuse(err) {
				out = "INT" // any type: the statement is not written
			}
			*t = out
		}
		ast.Inspect(stmt, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ColumnDef:
				if refuse(serialColumn(x, from, to)) {
					x.Type = "INT"
					break
				}
				set(&x.Type, nil)
				if to == keywords.DialectSQLServer && strings.HasPrefix(x.Type, "DATETIMEOFFSET") {
					offsetDefault(x)
				}
			case *ast.AlterTableOperation:
				if x.DataType != "" {
					set(&x.DataType, nil)
				}
			case *ast.CastExpression:
				if !x.TypeAsString {
					set(&x.Type, x.Expr)
				}
			case *ast.BinaryExpression:
				// Before the casts below it are renamed.
				refuse(oracleDateArith(x, from, to))
			}
			return true
		})
		return refused.orNil()
	}
	return step{pred: pred, apply: apply}, true
}

// offsetDefault writes a current-time default of a DATETIMEOFFSET column as
// SYSDATETIMEOFFSET(): CURRENT_TIMESTAMP has no offset, so SQL Server would
// store the server's local time as +00:00.
//
//	https://learn.microsoft.com/en-us/sql/t-sql/functions/sysdatetimeoffset-transact-sql
func offsetDefault(col *ast.ColumnDef) {
	for i := range col.Constraints {
		switch d := unparen(col.Constraints[i].Default).(type) {
		case *ast.Identifier:
			if d == nil || d.Quoted || !strings.EqualFold(d.Name, "CURRENT_TIMESTAMP") {
				continue
			}
		case *ast.FunctionCall:
			if d == nil || d.NameQuote != 0 || (!strings.EqualFold(d.Name, "NOW") && !strings.EqualFold(d.Name, "CURRENT_TIMESTAMP")) {
				continue
			}
		default:
			continue
		}
		col.Constraints[i].Default = &ast.FunctionCall{Name: "SYSDATETIMEOFFSET"}
	}
}

// oracleDateArith refuses + and - on a cast to Oracle DATE for the targets
// that get a timestamp type: Oracle counts days, a timestamp does not. MySQL,
// MariaDB and SQLite are refused by dateArithStep.
func oracleDateArith(b *ast.BinaryExpression, from, to keywords.SQLDialect) error {
	if from != keywords.DialectOracle || dateNumeric(to) || (b.Operator != "+" && b.Operator != "-") {
		return nil
	}
	for _, e := range []ast.Expression{b.Left, b.Right} {
		c, ok := unparen(e).(*ast.CastExpression)
		if !ok || c == nil || !strings.EqualFold(strings.TrimSpace(c.Type), "DATE") {
			continue
		}
		// SYSDATE and CURRENT_DATE arithmetic has its own refusal.
		if id, ok := unparen(c.Expr).(*ast.Identifier); ok && id != nil &&
			(strings.EqualFold(id.Name, "SYSDATE") || strings.EqualFold(id.Name, "CURRENT_DATE")) {
			continue
		}
		return typeError("DATE", to, "Oracle DATE holds a time of day and + and - count days, which a "+string(to)+" timestamp does not",
			"use the target's date arithmetic functions")
	}
	return nil
}

// meaningType returns the target spelling of typ. operand is the CAST operand,
// nil for a column.
func meaningType(typ string, from, to keywords.SQLDialect, operand ast.Expression) (string, error) {
	word, arg, ok := typeWords(typ)
	if !ok {
		return typ, nil
	}
	if arg != "" && mysqlFamily(from) && !mysqlFamily(to) && !isWarehouse(to) {
		typ = dumpInteger(typ, word, arg, to)
	}
	switch word {
	case "TIMESTAMP", "ROWVERSION":
		if from == keywords.DialectSQLServer {
			return "", typeError(typ, to, "SQL Server TIMESTAMP and ROWVERSION are a row version, not a date and time",
				"use a binary column that the application or a trigger updates")
		}
	case "DATE":
		if from == keywords.DialectOracle && arg == "" {
			return oracleDate(to), nil
		}
	case "NUMERIC", "DECIMAL", "DEC", "NUMBER":
		if arg == "" {
			return bareNumeric(typ, word, from, to, operand)
		}
		return typ, nil
	}
	if out, err := targetType(typ, word, arg, from, to, operand != nil); out != "" || err != nil {
		return out, err
	}
	if to == keywords.DialectSQLServer {
		return sqlServerTimestamp(typ, word, arg, from, operand)
	}
	return typ, nil
}

// oracleDate spells Oracle DATE, a date and time to the second.
func oracleDate(to keywords.SQLDialect) string {
	switch to {
	case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectSQLite, keywords.DialectBigQuery:
		return "DATETIME"
	case keywords.DialectSQLServer:
		return "DATETIME2(0)"
	case keywords.DialectSnowflake:
		return "TIMESTAMP_NTZ(0)"
	case keywords.DialectClickHouse:
		return "DateTime64(0)"
	case keywords.DialectRedshift:
		return "TIMESTAMP" // Redshift takes no precision
	}
	return "TIMESTAMP(0)"
}

// bareDefault is what the target reads NUMERIC / DECIMAL without a precision
// as; "" for a target that keeps every digit, or that ignores the precision.
func bareDefault(to keywords.SQLDialect) string {
	switch to {
	case keywords.DialectPostgreSQL, keywords.DialectSQLite, keywords.DialectGeneric, "":
		return ""
	case keywords.DialectOracle:
		return "(38,0)"
	}
	return decimalDefault(to)
}

// bareNumeric handles NUMERIC, DECIMAL, DEC and NUMBER without a precision.
func bareNumeric(typ, word string, from, to keywords.SQLDialect, operand ast.Expression) (string, error) {
	if to == keywords.DialectSQLite || to == keywords.DialectGeneric || to == "" {
		return typ, nil
	}
	def := decimalDefault(from)
	if from == keywords.DialectOracle && word == "NUMBER" {
		def = "" // unlike Oracle NUMERIC and DECIMAL, which have scale 0
	}
	if def == "" {
		switch {
		case to == keywords.DialectPostgreSQL:
			if word == "NUMBER" {
				return "NUMERIC", nil
			}
			return typ, nil
		case to == keywords.DialectOracle:
			// Oracle NUMERIC has scale 0; NUMBER keeps the decimals.
			return "NUMBER", nil
		case operand != nil && (isIntegerTyped(operand) || integerText(operand)):
			def = "(38,0)" // nothing to lose but digits above the default
		case operand != nil && from == keywords.DialectSQLite && mysqlFamily(to):
			return typ, nil // refused by mysqlCastStep, with or without a precision
		default:
			return "", typeError(typ, to, fmt.Sprintf("%s %s without a precision keeps every digit, while %s rounds it to DECIMAL%s",
				from, word, to, bareDefault(to)), "give the precision and scale")
		}
	} else if def == bareDefault(to) && (word != "NUMBER" || to == keywords.DialectSnowflake) {
		// The same default under a name the target has: keep it as written.
		return typ, nil
	}
	switch {
	case to == keywords.DialectOracle:
		return "NUMBER" + def, nil
	case to == keywords.DialectBigQuery && def == "(38,0)":
		return "BIGNUMERIC" + def, nil // NUMERIC holds 29 integer digits
	case word == "NUMBER" && to != keywords.DialectSnowflake:
		return "DECIMAL" + def, nil
	}
	return strings.TrimSpace(typ) + def, nil
}

// sqlServerTimestamp spells TIMESTAMP types for SQL Server, where TIMESTAMP is
// a row version.
func sqlServerTimestamp(typ, word, arg string, from keywords.SQLDialect, operand ast.Expression) (string, error) {
	zoned := false
	switch word {
	case "TIMESTAMP":
		// BigQuery TIMESTAMP is a point in time, its DATETIME the wall clock.
		zoned = from == keywords.DialectBigQuery
	case "TIMESTAMP WITHOUT TIME ZONE", "TIMESTAMP_NTZ", "TIMESTAMPNTZ":
	case "TIMESTAMPTZ", "TIMESTAMP WITH TIME ZONE", "TIMESTAMP_TZ", "TIMESTAMP_LTZ",
		"TIMESTAMPLTZ", "TIMESTAMP WITH LOCAL TIME ZONE":
		zoned = true
	default:
		return typ, nil
	}
	const hint = "give a precision of 7 or less"
	if arg == "" {
		switch from {
		case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectClickHouse:
			arg = "0"
		case keywords.DialectSnowflake:
			return "", typeError(typ, keywords.DialectSQLServer, "it keeps 9 fractional digits, SQL Server at most 7", hint)
		case keywords.DialectSQLite:
			// Any number of digits: DATETIME2 without a precision keeps 7.
		default:
			arg = "6"
		}
	} else if p, err := strconv.Atoi(arg); err != nil || p > 7 {
		return "", typeError(typ, keywords.DialectSQLServer, "SQL Server keeps at most 7 fractional digits", hint)
	}
	name := "DATETIME2"
	if zoned {
		// A value without an offset is read in the session time zone by the
		// source and as UTC by SQL Server.
		if operand != nil && !hasOffset(operand) {
			return "", typeError(typ, keywords.DialectSQLServer, "the source reads a value without a time-zone offset in the session time zone, DATETIMEOFFSET reads it as UTC",
				"cast a string that ends in an offset such as +00:00")
		}
		name = "DATETIMEOFFSET"
	}
	if arg == "" {
		return name, nil
	}
	return name + "(" + arg + ")", nil
}

// The patterns are compiled on first use to keep them off the heap of
// programs that never transpile.
var offsetSuffix = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z| ?[+-]\d{2}:\d{2})$`)
})

func hasOffset(e ast.Expression) bool {
	s, ok := stringLiteral(unparen(e))
	return ok && offsetSuffix().MatchString(s)
}

// SQLite date and time values are ISO 8601 text. Its functions convert a text
// with an offset to UTC and print whole seconds.
var isoValue = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})?([ T]?(\d{2}:\d{2})(:\d{2}(\.\d+)?)?)?$`)
})

// sqliteLiteralExact reports whether SQLite's fn (DATE, TIME or DATETIME)
// reads the string s as the source reads it.
func sqliteLiteralExact(fn, s string) bool {
	m := isoValue().FindStringSubmatch(s)
	if m == nil {
		return false
	}
	date, clock, fraction := m[1], m[3], strings.Trim(m[5], ".0")
	if date != "" {
		if _, err := time.Parse("2006-01-02", date); err != nil {
			return false
		}
		// The date and the time are separated by one space or T.
		if m[2] != "" && m[2][0] != ' ' && m[2][0] != 'T' {
			return false
		}
	}
	if clock != "" {
		if _, err := time.Parse("15:04", clock); err != nil || (m[4] != "" && m[4][1] > '5') {
			return false
		}
	}
	switch fn {
	case "DATE":
		return date != ""
	case "TIME":
		return clock != "" && fraction == ""
	}
	return date != "" && fraction == ""
}

// wholeSeconds reports whether e is a current date or time, or a date SQLite
// built: none has a fraction or an offset.
func wholeSeconds(e ast.Expression) bool {
	switch x := unparen(e).(type) {
	case *ast.Identifier:
		return x != nil && !x.Quoted && x.QuoteStyle == 0 &&
			(strings.EqualFold(x.Name, "CURRENT_DATE") || strings.EqualFold(x.Name, "CURRENT_TIMESTAMP"))
	case *ast.FunctionCall:
		return x != nil && len(x.Arguments) == 1 && (strings.EqualFold(x.Name, "DATE") || strings.EqualFold(x.Name, "DATETIME"))
	}
	return false
}

// sqliteDateCastStep writes casts to date and time types as SQLite's date(),
// time() and datetime(): CAST(x AS DATE) gives a number there ('2024-01-01'
// becomes 2024). A cast that datetime() or time() would change is refused. It
// runs after dateArithStep, which reads the DATE casts.
//
// PostgreSQL: SELECT d::date, '2024-02-01'::timestamp
// SQLite:     SELECT DATE(d), DATETIME('2024-02-01')
func sqliteDateCastStep(from keywords.SQLDialect) step {
	return exprStep(isCast, func(e ast.Expression) (ast.Expression, error) {
		c, ok := e.(*ast.CastExpression)
		if !ok || c == nil || c.TypeAsString {
			return e, nil
		}
		word, _, ok := typeWords(c.Type)
		if !ok {
			return e, nil
		}
		var fn string
		switch word {
		case "DATE", "DATE32":
			fn = "DATE"
		case "TIME", "TIME WITHOUT TIME ZONE":
			fn = "TIME"
		case "TIMESTAMP", "TIMESTAMP WITHOUT TIME ZONE", "TIMESTAMP_NTZ", "TIMESTAMPNTZ", "DATETIME", "DATETIME2", "DATETIME64", "SMALLDATETIME":
			fn = "DATETIME"
		case "TIMETZ", "TIME WITH TIME ZONE", "TIMESTAMPTZ", "TIMESTAMP WITH TIME ZONE", "TIMESTAMP_TZ",
			"TIMESTAMP_LTZ", "TIMESTAMPLTZ", "TIMESTAMP WITH LOCAL TIME ZONE", "DATETIMEOFFSET":
			return nil, typeError(c.Type, keywords.DialectSQLite, "SQLite has no time-zone-aware type and its date functions convert offsets to UTC",
				"convert to UTC in the source and cast to a type without a time zone")
		default:
			return e, nil
		}
		refuse := func() (ast.Expression, error) {
			return nil, typeError(c.Type, keywords.DialectSQLite, "SQLite's "+strings.ToLower(fn)+"() would not give the same value: it drops fractional seconds, converts offsets to UTC and reads only ISO 8601 text",
				"cast an ISO 8601 literal with whole seconds, cast to DATE, or compare the stored text")
		}
		if s, isString := stringLiteral(unparen(c.Expr)); isString {
			if !sqliteLiteralExact(fn, s) {
				return refuse()
			}
		} else if lit, isLit := unparen(c.Expr).(*ast.LiteralValue); isLit && lit != nil {
			if lit.Value != nil && !strings.EqualFold(lit.Type, "null") {
				return refuse() // DATE(20240101) reads a Julian day number
			}
		} else if fn != "DATE" && !wholeSeconds(c.Expr) {
			// Oracle DATE and ClickHouse DateTime have no fraction themselves.
			if word != "DATETIME" || (from != keywords.DialectOracle && from != keywords.DialectClickHouse) {
				return refuse()
			}
		}
		return &ast.FunctionCall{Name: fn, Arguments: []ast.Expression{c.Expr}}, nil
	})
}
