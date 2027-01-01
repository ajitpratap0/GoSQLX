// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transpiler

import (
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// outside says what SUBSTR reads for a start outside the string: 0, or
// further from the end than the string is long.
type outside uint8

const (
	outsideEmpty outside = iota // an empty string
	outsideFirst                // as from position 1
	outsideCount                // from position 1, the positions before it count towards the length
)

// zeroStart is what d's SUBSTR reads for start 0.
func zeroStart(d keywords.SQLDialect) outside {
	switch startOf(d) {
	case startEmpty:
		return outsideEmpty
	case startOne:
		return outsideFirst
	}
	return outsideCount
}

// shortStart is what d's SUBSTR reads for a negative start when the string is
// shorter than that. Run on MySQL 8.4, MariaDB 11.8, SQLite and ClickHouse
// 26.12; the others are documented:
//
//	https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/SUBSTR.html
//	https://docs.snowflake.com/en/sql-reference/functions/substr
//	https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/string_functions#substr
func shortStart(d keywords.SQLDialect) outside {
	switch d {
	case dMySQL, dMariaDB, dOracle, dSnowflake:
		return outsideEmpty
	case dBigQuery:
		return outsideFirst
	}
	return outsideCount
}

// translateComputedStart writes SUBSTR(args...) so that a start below 1, known
// only when the query runs, gives what it gives in the source. args are the
// values of f's arguments. A bound parameter is copied: a parameter can be
// written only once, and its value is the caller's.
func translateComputedStart(f *ast.FunctionCall, args []ast.Expression, from, to keywords.SQLDialect) (ast.Expression, error) {
	if l, ok := args[1].(*ast.LiteralValue); ok && strings.EqualFold(l.Type, "string") {
		return f, nil // PostgreSQL SUBSTRING(s FROM 'pattern')
	}
	if isParameter(args[1]) || atLeast(args[1], 1) || neverBelow(args[1]) && zeroStart(from) == zeroStart(to) {
		return f, nil
	}
	refuse := func(hint string) (ast.Expression, error) {
		return nil, &UnsupportedConstructError{Construct: strings.ToUpper(f.Name) + " with a start that may be below 1", Pos: f.Pos, Target: to, Hint: hint}
	}
	b := substringBuilder{f: f, args: args, to: to}
	if !repeatable(args[1]) || len(args) == 3 && !repeatable(args[2]) {
		return refuse("the dialects read a start of 0 or less differently; use a start that is at least 1, for example GREATEST(n, 1)")
	}
	fromWindow, toWindow := startOf(from) == startWindow, startOf(to) == startWindow
	zero, short := zeroStart(from), shortStart(from)
	negative := !neverBelow(args[1])
	_, fixed := intValue(args[1]) // then it is negative
	switch {
	case fromWindow && startOf(to) == startLite:
		// SQLite reads 0 as the source does.
		b.arm(b.compare("<", 0), outsideCount, b.start)
	case fromWindow:
		b.arm(b.compare("<", 1), outsideCount, b.start)
	case toWindow && to == dSQLServer:
		return refuse("use RIGHT() or compute the start from LEN(); the source counts a negative start from the end")
	case !repeatable(args[0]):
		return refuse("the source counts a negative start from the end of the string; use a column as the string, or a start that is at least 1")
	case toWindow:
		// The window reads a start before the string as outsideCount does.
		if zero != outsideCount && !fixed {
			b.arm(b.compare("=", 0), zero, b.start)
		}
		if short != outsideCount && negative {
			b.arm(b.shorter(), short, b.fromEnd)
		}
		if negative {
			b.starts = append(b.starts, ast.WhenClause{Condition: b.compare("<", 0), Result: b.fromEnd()})
		}
	default:
		if zero != zeroStart(to) && !fixed && (len(args) == 3 || zero == outsideEmpty || zeroStart(to) == outsideEmpty) {
			b.arm(b.compare("=", 0), zero, b.start)
		}
		if short != shortStart(to) && negative && (len(args) == 3 || short == outsideEmpty || shortStart(to) == outsideEmpty) {
			b.arm(b.shorter(), short, b.fromEnd)
		}
	}
	if len(b.starts) == 0 {
		return f, nil
	}
	return b.call(), nil
}

// substringBuilder writes the CASE expressions for the start and the length.
type substringBuilder struct {
	f       *ast.FunctionCall
	args    []ast.Expression
	to      keywords.SQLDialect
	starts  []ast.WhenClause
	lengths []ast.WhenClause
}

func (b *substringBuilder) copyArg(i int) ast.Expression {
	c, _ := cloneExpression(b.args[i])
	return c
}

func (b *substringBuilder) start() ast.Expression { return operandOf(b.copyArg(1)) }

// length is the length of the string in the unit the target's SUBSTR counts.
func (b *substringBuilder) length() ast.Expression {
	name := "LENGTH"
	if lengthInBytes(b.to) {
		name = "CHAR_LENGTH"
	}
	return &ast.FunctionCall{Name: name, Arguments: []ast.Expression{b.copyArg(0)}, Pos: b.f.Pos}
}

func (b *substringBuilder) compare(op string, n int) ast.Expression {
	return &ast.BinaryExpression{Left: b.start(), Operator: op, Right: numberLiteral(n)}
}

// shorter is true when the string is shorter than a negative start.
func (b *substringBuilder) shorter() ast.Expression {
	if n, ok := intValue(b.args[1]); ok {
		return &ast.BinaryExpression{Left: b.length(), Operator: "<", Right: numberLiteral(-n)}
	}
	return &ast.BinaryExpression{Left: b.start(), Operator: "<", Right: &ast.UnaryExpression{Operator: ast.Minus, Expr: b.length()}}
}

// fromEnd is the position a negative start stands for.
func (b *substringBuilder) fromEnd() ast.Expression {
	return plus(plus(b.length(), b.start()), numberLiteral(1))
}

// arm adds the case cond, in which the source reads o. position gives the
// first position the source reads, which is below 1.
func (b *substringBuilder) arm(cond ast.Expression, o outside, position func() ast.Expression) {
	start := numberLiteral(1)
	if o == outsideEmpty {
		start = plus(b.length(), numberLiteral(1))
	}
	b.starts = append(b.starts, ast.WhenClause{Condition: cond, Result: start})
	if len(b.args) < 3 {
		return
	}
	if o != outsideCount {
		if len(b.lengths) > 0 {
			b.lengths = append(b.lengths, ast.WhenClause{Condition: cloned(cond), Result: b.copyArg(2)})
		}
		return
	}
	// The source reads up to position + length - 1.
	end := func() ast.Expression { return plus(position(), operandOf(b.copyArg(2))) }
	none := &ast.BinaryExpression{Left: end(), Operator: "<", Right: numberLiteral(2)}
	b.lengths = append(b.lengths,
		ast.WhenClause{Condition: &ast.BinaryExpression{Left: cloned(cond), Operator: "AND", Right: none}, Result: numberLiteral(0)},
		ast.WhenClause{Condition: cloned(cond), Result: &ast.BinaryExpression{Left: end(), Operator: "-", Right: numberLiteral(1)}})
}

func (b *substringBuilder) call() ast.Expression {
	args := make([]ast.Expression, len(b.args))
	copy(args, b.args)
	args[1] = &ast.CaseExpression{WhenClauses: b.starts, ElseClause: args[1]}
	if len(b.lengths) > 0 {
		args[2] = &ast.CaseExpression{WhenClauses: b.lengths, ElseClause: args[2]}
	}
	return &ast.FunctionCall{Name: b.f.Name, Arguments: args, Pos: b.f.Pos}
}

func cloned(e ast.Expression) ast.Expression {
	c, _ := cloneExpression(e)
	return c
}

func plus(a, b ast.Expression) ast.Expression {
	return &ast.BinaryExpression{Left: a, Operator: "+", Right: b}
}

func numberLiteral(n int) ast.Expression { return intLiteral(strconv.Itoa(n)) }

// isParameter reports a bound parameter, with or without a cast.
func isParameter(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.LiteralValue:
		return x.Type == "placeholder"
	case *ast.Identifier:
		return x.Name != "" && strings.IndexByte("@:$?", x.Name[0]) >= 0
	case *ast.ParenthesizedExpression:
		return isParameter(x.Expr)
	case *ast.CastExpression:
		return isParameter(x.Expr)
	}
	return false
}

// neverBelow reports a number that is 0 or more, or NULL, on every row.
func neverBelow(e ast.Expression) bool { return atLeast(e, 0) }

// atLeast reports a number that is NULL or at least n on every row, for n 0 or 1.
func atLeast(e ast.Expression, n int) bool {
	if v, ok := intValue(e); ok {
		return v >= n
	}
	switch x := e.(type) {
	case *ast.LiteralValue:
		return strings.EqualFold(x.Type, "null")
	case *ast.ParenthesizedExpression:
		return atLeast(x.Expr, n)
	case *ast.CastExpression:
		return atLeast(x.Expr, n)
	case *ast.PositionExpression:
		return n == 0
	case *ast.CaseExpression: // such as GREATEST, rewritten for its NULLs
		for i := range x.WhenClauses {
			if !atLeast(x.WhenClauses[i].Result, n) {
				return false
			}
		}
		return x.ElseClause == nil || atLeast(x.ElseClause, n)
	case *ast.BinaryExpression:
		if x.CustomOp != nil {
			return false
		}
		switch x.Operator {
		case "+":
			return atLeast(x.Left, n) && atLeast(x.Right, 0) || atLeast(x.Left, 0) && atLeast(x.Right, n)
		case "*":
			return atLeast(x.Left, n) && atLeast(x.Right, n)
		}
	case *ast.FunctionCall:
		if x.NameQuote != 0 {
			return false
		}
		switch strings.ToUpper(x.Name) {
		case "INSTR", "LOCATE", "POSITION", "STRPOS", "CHARINDEX", "POSITIONUTF8",
			"LENGTH", "CHAR_LENGTH", "CHARACTER_LENGTH", "OCTET_LENGTH", "LENGTHB", "LEN", "ABS", "COUNT":
			if len(x.Arguments) == 1 && strings.Contains(strings.ToUpper(x.Name), "LEN") {
				if l, ok := x.Arguments[0].(*ast.LiteralValue); ok {
					if s, ok := stringValue(l); ok && s != "" {
						return true
					}
				}
			}
			return n == 0
		case "ROW_NUMBER", "RANK", "DENSE_RANK":
			return true
		case "GREATEST":
			for _, a := range x.Arguments {
				if atLeast(a, n) {
					return true
				}
			}
		case "MAX": // SQLite's MAX of several values
			for _, a := range x.Arguments {
				if len(x.Arguments) > 1 && atLeast(a, n) {
					return true
				}
			}
		case "COALESCE", "IFNULL", "NVL", "LEAST":
			for _, a := range x.Arguments {
				if !atLeast(a, n) {
					return false
				}
			}
			return len(x.Arguments) > 0
		}
	}
	return false
}
