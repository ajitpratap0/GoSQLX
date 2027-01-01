// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// castRoundsInteger lists the dialects whose CAST to an integer rounds to the
// nearest whole number.
// https://www.postgresql.org/docs/current/datatype-numeric.html
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/CAST.html
// https://docs.snowflake.com/en/sql-reference/data-type-conversion
// https://cloud.google.com/bigquery/docs/reference/standard-sql/conversion_functions#cast_as_int64
func castRoundsInteger(d keywords.SQLDialect) bool {
	switch d {
	case keywords.DialectPostgreSQL, keywords.DialectOracle, keywords.DialectSnowflake, keywords.DialectBigQuery:
		return true
	}
	return false
}

// integerCastStep keeps the whole number a CAST of a fraction gives where one
// dialect drops the fraction and the other rounds it. mysqlCastStep handles
// MySQL and MariaDB as the target, signedCast handles them as the source.
//
//	SQLite:     SELECT CAST(a * 1.5 AS INTEGER)
//	PostgreSQL: SELECT CAST(TRUNC(a * 1.5) AS INTEGER)
//
// An operand without a visible fraction, such as a column, is left as written:
// it can hold text, which TRUNC and ROUND reject.
func integerCastStep(from, to keywords.SQLDialect) (step, bool) {
	if !IntegerCastDiffers(from, to) {
		return step{}, false
	}
	return exprStep(isCast, func(e ast.Expression) (ast.Expression, error) {
		c, ok := e.(*ast.CastExpression)
		if ok && c != nil && !c.TypeAsString && integerTypeName(c.Type) && hasFraction(c.Expr) {
			WholeOperand(c, from, to)
		}
		return e, nil
	}), true
}

// IntegerCastDiffers reports whether CAST(1.5 AS INTEGER) differs in from and to.
func IntegerCastDiffers(from, to keywords.SQLDialect) bool {
	return castTruncatesInteger(from) && castRoundsInteger(to) || castRoundsInteger(from) && castTruncatesInteger(to)
}

// WholeOperand rounds or truncates the operand of c as from does.
func WholeOperand(c *ast.CastExpression, from, to keywords.SQLDialect) {
	if f, ok := unparen(c.Expr).(*ast.FunctionCall); ok && f.NameQuote == 0 {
		switch strings.ToUpper(f.Name) {
		case "TRUNC", "ROUND", "FLOOR", "CEIL", "CEILING":
			if len(f.Arguments) == 1 {
				return
			}
		}
	}
	if castTruncatesInteger(from) {
		c.Expr = &ast.FunctionCall{Name: "TRUNC", Arguments: []ast.Expression{c.Expr}}
		return
	}
	if to == keywords.DialectClickHouse {
		// ClickHouse rounds a tie of floats to the even number and one of
		// decimals away from zero, as PostgreSQL rounds its numeric.
		// https://clickhouse.com/docs/sql-reference/functions/rounding-functions#round
		c.Expr = &ast.FunctionCall{Name: "toDecimal128", Arguments: []ast.Expression{c.Expr, intLit(10)}}
	}
	c.Expr = &ast.FunctionCall{Name: "ROUND", Arguments: []ast.Expression{c.Expr, intLit(0)}}
}

func integerTypeName(typ string) bool {
	base, _, ok := splitType(UnwrapClickHouse(typ))
	base = strings.ToUpper(base)
	switch base {
	case "INT16", "INT32", "UINT8", "UINT16", "UINT32", "UINT64":
		return true
	}
	return ok && integerTypes[base]
}

// hasFraction reports whether e is a number that shows a decimal point: a
// literal, a cast to a fractional type, or arithmetic with one of them.
func hasFraction(e ast.Expression) bool {
	switch x := unparen(e).(type) {
	case *ast.LiteralValue:
		return x != nil && x.Type == "float"
	case *ast.UnaryExpression:
		return x != nil && (x.Operator == ast.Minus || x.Operator == ast.Plus) && hasFraction(x.Expr)
	case *ast.CastExpression:
		if x == nil || x.TypeAsString {
			return false
		}
		base, _, ok := splitType(UnwrapClickHouse(x.Type))
		if !ok {
			return false
		}
		switch strings.ToUpper(base) {
		case "DECIMAL", "NUMERIC", "REAL", "DOUBLE", "DOUBLE PRECISION", "FLOAT", "FLOAT4", "FLOAT8", "FLOAT32", "FLOAT64", "NUMBER", "BINARY_FLOAT", "BINARY_DOUBLE":
			return true
		}
	case *ast.BinaryExpression:
		if x == nil || x.CustomOp != nil || x.Not {
			return false
		}
		switch x.Operator {
		case "+", "-", "*", "/":
			return hasFraction(x.Left) || hasFraction(x.Right)
		}
	}
	return false
}

// charCastStep gives CAST(x AS CHAR) of MySQL and MariaDB, which keeps the
// whole text, a type without a length of one.
// https://dev.mysql.com/doc/refman/8.4/en/cast-functions.html#function_cast
// https://www.postgresql.org/docs/current/datatype-character.html
// https://learn.microsoft.com/en-us/sql/t-sql/data-types/char-and-varchar-transact-sql
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Data-Types.html
func charCastStep(from, to keywords.SQLDialect) (step, bool) {
	if from != keywords.DialectMySQL && from != keywords.DialectMariaDB {
		return step{}, false
	}
	var typ string
	switch to {
	case keywords.DialectPostgreSQL:
		typ = "TEXT"
	case keywords.DialectSQLServer:
		typ = "NVARCHAR(MAX)"
	case keywords.DialectOracle:
		typ = "VARCHAR2(4000)"
	default:
		return step{}, false
	}
	return exprStep(isCast, func(e ast.Expression) (ast.Expression, error) {
		if c, ok := e.(*ast.CastExpression); ok && c != nil && !c.TypeAsString && (strings.EqualFold(c.Type, "CHAR") || strings.EqualFold(c.Type, "NCHAR")) {
			c.Type = typ
		}
		return e, nil
	}), true
}
