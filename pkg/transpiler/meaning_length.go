// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// belowZero says what a string function reads for a length below 0.
type belowZero uint8

const (
	lengthError  belowZero = iota // the statement fails
	lengthEmpty                   // an empty string, NULL in Oracle
	lengthBefore                  // SQLite: the characters before the start
	lengthTrim                    // the characters up to that many from the other end
)

// substrBelowZero is what d's SUBSTR reads for a length below 0. Run on
// PostgreSQL 17, MySQL 8.4, MariaDB 11.8, SQLite and ClickHouse 26.12:
//
//	https://sqlite.org/lang_corefunc.html#substr
//	https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/SUBSTR.html
//	https://docs.snowflake.com/en/sql-reference/functions/substr
//	https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/string_functions#substr
func substrBelowZero(d keywords.SQLDialect) belowZero {
	switch d {
	case dMySQL, dMariaDB, dOracle, dSnowflake:
		return lengthEmpty
	case dSQLite:
		return lengthBefore
	case dClickHouse:
		return lengthTrim
	}
	return lengthError
}

// endsBelowZero is what d's LEFT and RIGHT read for a length below 0:
//
//	https://www.postgresql.org/docs/current/functions-string.html
//	https://docs.snowflake.com/en/sql-reference/functions/left
func endsBelowZero(d keywords.SQLDialect) belowZero {
	switch d {
	case dPostgres, dRedshift, dClickHouse:
		return lengthTrim
	case dMySQL, dMariaDB, dSnowflake:
		return lengthEmpty
	}
	return lengthError
}

const (
	hintLength     = "the dialects read a length below 0 differently; use a length that is at least 0"
	constructBelow = " with a length that may be below 0"
)

// translateLength rewrites args[2], the length of a SUBSTR that may be below
// 0, and for SQLite the start too, so that the target reads what the source
// does. It reports whether it changed args. A bound parameter is copied, as a
// start is; see translateComputedStart.
func translateLength(f *ast.FunctionCall, args []ast.Expression, from, to keywords.SQLDialect) (bool, error) {
	source, target := substrBelowZero(from), substrBelowZero(to)
	if v, ok := intValue(args[1]); ok && v == 1 {
		// No character is before the first.
		if source == lengthBefore {
			source = lengthEmpty
		}
		if target == lengthBefore {
			target = lengthEmpty
		}
	}
	if source == lengthError || source == target || isParameter(args[2]) {
		return false, nil
	}
	refuse := func(hint string) (bool, error) {
		return false, &UnsupportedConstructError{Construct: strings.ToUpper(f.Name) + constructBelow, Pos: f.Pos, Target: to, Hint: hint}
	}
	if !repeatable(args[2]) {
		return refuse(hintLength)
	}
	b := substringBuilder{f: f, args: []ast.Expression{args[0], args[1], args[2]}, to: to}
	n := func() ast.Expression { return operandOf(b.copyArg(2)) }
	if source == lengthEmpty {
		args[2] = b.lengthCase(whenClause(nil, numberLiteral(0)))
		return true, nil
	}
	if !atLeast(args[1], 1) || !repeatable(args[1]) {
		return refuse(hintLength + ", or a start that is at least 1")
	}
	if source == lengthBefore {
		// -n characters that end before the start, as many as there are.
		inside := func() ast.Expression {
			return &ast.BinaryExpression{Left: plus(b.start(), n()), Operator: ">", Right: numberLiteral(1)}
		}
		minus := func(e ast.Expression) ast.Expression { return &ast.UnaryExpression{Operator: ast.Minus, Expr: e} }
		args[1] = &ast.CaseExpression{WhenClauses: []ast.WhenClause{
			b.below(inside(), plus(b.start(), n())), b.below(nil, numberLiteral(1))}, ElseClause: args[1]}
		args[2] = b.lengthCase(whenClause(inside(), minus(n())),
			whenClause(nil, &ast.BinaryExpression{Left: b.start(), Operator: "-", Right: numberLiteral(1)}))
		return true, nil
	}
	// ClickHouse leaves out the last -n characters.
	if to == dSQLServer || !repeatable(args[0]) {
		return refuse(hintLength)
	}
	last := func() ast.Expression { return plus(b.length(), n()) }
	args[2] = b.lengthCase(
		whenClause(&ast.BinaryExpression{Left: last(), Operator: ">=", Right: b.start()},
			plus(&ast.BinaryExpression{Left: last(), Operator: "-", Right: b.start()}, numberLiteral(1))),
		whenClause(nil, numberLiteral(0)))
	return true, nil
}

func whenClause(cond, result ast.Expression) ast.WhenClause {
	return ast.WhenClause{Condition: cond, Result: result}
}

// below is the case of a length below 0 in which also is true, or any when
// also is nil.
func (b *substringBuilder) below(also, result ast.Expression) ast.WhenClause {
	var cond ast.Expression = &ast.BinaryExpression{Left: operandOf(b.copyArg(2)), Operator: "<", Right: numberLiteral(0)}
	if also != nil {
		cond = &ast.BinaryExpression{Left: cond, Operator: "AND", Right: also}
	}
	return whenClause(cond, result)
}

// lengthCase is the length with the given cases for a length below 0.
func (b *substringBuilder) lengthCase(cases ...ast.WhenClause) ast.Expression {
	if v, ok := intValue(b.args[2]); ok && v < 0 && len(cases) == 1 {
		return cases[0].Result
	}
	for i, c := range cases {
		cases[i] = b.below(c.Condition, c.Result)
	}
	return &ast.CaseExpression{WhenClauses: cases, ElseClause: b.args[2]}
}

// translateEnds translates LEFT(s, n) and RIGHT(s, n): a length below 0, and
// the call itself for SQLite and Oracle, which have neither.
func translateEnds(f *ast.FunctionCall, name string, from, to keywords.SQLDialect) (ast.Expression, error) {
	if len(f.Arguments) != 2 || startOf(from) == startOther || startOf(to) == startOther || from == dSQLite || from == dOracle {
		return f, nil
	}
	s, n := f.Arguments[0], f.Arguments[1]
	refuse := func(hint string) (ast.Expression, error) {
		return nil, &UnsupportedConstructError{Construct: name + constructBelow, Pos: f.Pos, Target: to, Hint: hint}
	}
	source, target := endsBelowZero(from), endsBelowZero(to)
	absent := to == dSQLite || to == dOracle
	if absent {
		target = lengthError
		if to == dOracle || name == "LEFT" { // as SUBSTR(s, 1, n) reads it
			target = lengthEmpty
		}
	}
	b := substringBuilder{f: f, args: []ast.Expression{s, n, n}, to: to}
	v, fixed := intValue(n)
	if !atLeast(n, 0) && !isParameter(n) && source != target && source != lengthError {
		switch {
		case !repeatable(n):
			return refuse(hintLength)
		case source == lengthEmpty:
			n = b.lengthCase(whenClause(nil, numberLiteral(0)))
		case to == dSQLServer || !repeatable(s):
			return refuse(hintLength)
		case v < 0:
			n = &ast.CaseExpression{WhenClauses: []ast.WhenClause{whenClause(
				&ast.BinaryExpression{Left: b.length(), Operator: ">", Right: numberLiteral(-v)},
				&ast.BinaryExpression{Left: b.length(), Operator: "-", Right: numberLiteral(-v)})}, ElseClause: numberLiteral(0)}
		default:
			rest := func() ast.Expression { return plus(b.length(), operandOf(b.copyArg(2))) }
			n = b.lengthCase(whenClause(&ast.BinaryExpression{Left: rest(), Operator: ">", Right: numberLiteral(0)}, rest()),
				whenClause(nil, numberLiteral(0)))
		}
	}
	call := func(name string, args ...ast.Expression) ast.Expression {
		return &ast.FunctionCall{Name: name, Arguments: args, Pos: f.Pos}
	}
	if !absent {
		if n == f.Arguments[1] {
			return f, nil
		}
		return call(name, s, n), nil
	}
	if name == "LEFT" {
		return call("SUBSTR", s, numberLiteral(1), n), nil
	}
	negated := func(e ast.Expression) ast.Expression { return &ast.UnaryExpression{Operator: ast.Minus, Expr: e} }
	v, fixed = intValue(n)
	if fixed && v == 0 {
		return call("SUBSTR", s, numberLiteral(1), n), nil
	}
	if !fixed && !repeatable(f.Arguments[1]) || to == dOracle && !repeatable(s) {
		return nil, &UnsupportedConstructError{Construct: "RIGHT()", Pos: f.Pos, Target: to,
			Hint: "write SUBSTR(s, -n), and check a string that is shorter than n"}
	}
	start := cloned(n)
	if to == dOracle { // a start before the string gives NULL
		start = call("LEAST", start, b.length())
	}
	if fixed {
		return call("SUBSTR", s, negated(start)), nil
	}
	return call("SUBSTR", s, negated(operandOf(start)), n), nil
}
