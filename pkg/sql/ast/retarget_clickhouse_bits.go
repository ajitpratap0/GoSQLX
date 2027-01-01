// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import (
	"math"
	"strconv"
	"strings"
)

// ClickHouse gives a literal the narrowest type that holds it, and its bit
// functions return the type of their operands: bitShiftLeft(1, 10) is a UInt8,
// 0, and bitNot(1) is 254. The other engines compute in 32 or 64 bits, so the
// operand gets the width of the source.
// https://clickhouse.com/docs/sql-reference/functions/bit-functions
// https://www.postgresql.org/docs/17/sql-syntax-lexical.html#SQL-SYNTAX-CONSTANTS-NUMERIC
// https://dev.mysql.com/doc/refman/8.4/en/bit-functions.html (BIGINT UNSIGNED)

// clickHouseBits prepares the operands of the bit operator op, where right is
// nil for ~.
func (r *operatorRetargeter) clickHouseBits(op string, left, right Expression) (l, rt Expression) {
	shift := op == "<<" || op == ">>"
	if !shift && op != "~" {
		// 200 & -1 is an Int8 when both sides are short literals.
		if !negativeLiteral(left) && !negativeLiteral(right) {
			return left, right
		}
		if r.from == "mysql" || r.from == "mariadb" {
			return unsignedBits(left), unsignedBits(right)
		}
	}
	switch r.from {
	case "mysql", "mariadb":
		return unsignedBits(left), right
	case "postgresql", "redshift", "sqlserver", "sqlite", "bigquery", "snowflake":
		// bitShiftRight(-1, 8) is 0: an Int8 has no more bits.
		if op == "<<" || op == "~" || op == ">>" && negativeLiteral(left) || op != ">>" && intLiteral(left) && intLiteral(right) {
			return r.widenBits(left, op == "<<"), right
		}
	}
	return left, right
}

// unsignedBits converts e to the BIGINT UNSIGNED in which MySQL computes.
func unsignedBits(e Expression) Expression {
	e = withoutParens(e)
	if call, ok := e.(*FunctionCall); ok && len(call.Arguments) > 0 {
		switch call.Name {
		case "bitShiftLeft", "bitShiftRight", "bitNot":
			return e // converted already
		}
	}
	return &FunctionCall{Name: "toUInt64", Arguments: []Expression{e}}
}

// widenBits converts e unless its type is that of a column or a cast. A column
// of the sources that compute in 64 bits can be shorter in ClickHouse.
func (r *operatorRetargeter) widenBits(e Expression, shift bool) Expression {
	inner := withoutParens(e)
	switch x := inner.(type) {
	case *CastExpression:
		if shift && r.from == "sqlite" {
			break // its integers have 64 bits after any cast
		}
		return e
	case *Identifier:
		if shift && !r.bits32() {
			break
		}
		return e
	case *LiteralValue:
		if !intLiteral(x) {
			return e
		}
	case *FunctionCall:
		switch x.Name {
		case "bitShiftLeft", "bitNot":
			return e // converted already
		case "bitShiftRight":
			if len(x.Arguments) == 2 {
				x.Arguments[0] = r.widenBits(x.Arguments[0], shift)
			}
			return e
		case "bitAnd", "bitOr", "bitXor":
			// The result has the wider type of the two, so one is enough. The
			// 1 of (a | 1) << 2 makes a SMALLINT column an INTEGER.
			if len(x.Arguments) != 2 {
				return e
			}
			for i, arg := range x.Arguments {
				if shift && intLiteral(arg) && !converted(x.Arguments[1-i]) {
					x.Arguments[i] = r.widenBits(arg, shift)
					return e
				}
			}
			if !wideBits(x.Arguments[0]) && !wideBits(x.Arguments[1]) {
				x.Arguments[0] = r.widenBits(x.Arguments[0], false)
			}
			return e
		}
	}
	name := "toInt64"
	if r.bits32() {
		if shortNumbers(inner) {
			name = "toInt32"
		}
	}
	return &FunctionCall{Name: name, Arguments: []Expression{inner}}
}

// shortNumbers reports whether e is computed from literals of 32 bits only.
func shortNumbers(e Expression) bool {
	if v, ok := intValue(e); ok {
		return v >= math.MinInt32 && v <= math.MaxInt32
	}
	b, ok := withoutParens(e).(*BinaryExpression)
	if !ok || b == nil || b.CustomOp != nil || b.Not {
		return false
	}
	switch b.Operator {
	case "+", "-", "*", "%":
		return shortNumbers(b.Left) && shortNumbers(b.Right)
	}
	return false
}

// bits32 reports whether the source gives a short whole number 32 bits.
func (r *operatorRetargeter) bits32() bool {
	return r.from == "postgresql" || r.from == "redshift" || r.from == "sqlserver"
}

// wideBits reports whether widenBits leaves e as it is.
func wideBits(e Expression) bool {
	switch withoutParens(e).(type) {
	case *Identifier, *CastExpression:
		return true
	}
	return converted(e)
}

// converted reports whether e has a type that widenBits chose.
func converted(e Expression) bool {
	call, ok := withoutParens(e).(*FunctionCall)
	if !ok {
		return false
	}
	switch call.Name {
	case "bitShiftLeft", "bitNot", "toInt32", "toInt64":
		return true
	}
	return false
}

func withoutParens(e Expression) Expression {
	for {
		p, ok := e.(*ParenthesizedExpression)
		if !ok || p == nil {
			return e
		}
		e = p.Expr
	}
}

func intLiteral(e Expression) bool {
	_, ok := intValue(e)
	return ok
}

func negativeLiteral(e Expression) bool {
	v, ok := intValue(e)
	return ok && v < 0
}

// intValue returns the value of a whole number such as 5, -5 or (5).
func intValue(e Expression) (int64, bool) {
	switch x := withoutParens(e).(type) {
	case *LiteralValue:
		if x == nil {
			return 0, false
		}
		switch v := x.Value.(type) {
		case string:
			if x.Type != "int" {
				return 0, false
			}
			if len(v) > 1 && v[0] == '0' && v[1] >= '0' && v[1] <= '9' {
				v = strings.TrimLeft(v[:len(v)-1], "0") + v[len(v)-1:] // 08 is eight
			}
			n, err := strconv.ParseInt(v, 0, 64)
			return n, err == nil
		case int64:
			return v, true
		case int:
			return int64(v), true
		}
	case *UnaryExpression:
		if x != nil && x.Operator == Minus {
			v, ok := intValue(x.Expr)
			return -v, ok
		}
	}
	return 0, false
}
