// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rules

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Arithmetic that every engine accepts but evaluates differently (#1050). The
// engine results behind each rewrite were compared on PostgreSQL 17, MySQL
// 8.4, MariaDB 11, SQL Server (Azure SQL Edge), Oracle 23ai, ClickHouse 26 and
// SQLite 3.54.

// DateAddsDays reports whether date + n adds n days in d. MySQL, MariaDB and
// SQLite instead do numeric arithmetic on the date (DATE '2026-12-31' + 1 is
// 20261232 in MySQL and 2027 in SQLite); SQL Server rejects date + int.
func DateAddsDays(d keywords.SQLDialect) bool {
	switch d {
	case keywords.DialectPostgreSQL, keywords.DialectOracle, keywords.DialectSnowflake,
		keywords.DialectRedshift, keywords.DialectBigQuery, keywords.DialectClickHouse:
		return true
	}
	return false
}

func dateNumeric(d keywords.SQLDialect) bool {
	switch d {
	case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectSQLite:
		return true
	}
	return false
}

func mysqlFamily(d keywords.SQLDialect) bool {
	return d == keywords.DialectMySQL || d == keywords.DialectMariaDB
}

// dateArithStep returns the rewrite of date +/- integer and date - date for
// the pair, or false when both dialects read them the same way.
//
//	PostgreSQL: SELECT CURRENT_DATE + 1, d2 - d1
//	SQL Server: SELECT DATEADD(day, 1, CAST(GETDATE() AS DATE)), DATEDIFF(day, d1, d2)
//	MySQL:      SELECT DATE_ADD(CURRENT_DATE, INTERVAL 1 DAY), DATEDIFF(d2, d1)
//	SQLite:     SELECT DATE(CURRENT_DATE, '+1 days'), CAST(JULIANDAY(d2) - JULIANDAY(d1) AS INTEGER)
//
// Only operands the tree proves to be a DATE (CURRENT_DATE, a DATE literal, a
// cast to DATE) and a whole number (an integer literal, a cast to an integer
// type, +, - and * of those) are rewritten; a DATE plus an operand of unknown
// type is refused for these targets, and so, for MySQL, MariaDB and SQLite, is
// + or - of another operand the tree shows to be a date or time (a TIMESTAMP
// cast, now(), MAX(CURRENT_DATE)). A column of unknown type is copied: the
// tree has no schema. A source that reads date + n as numbers
// (MySQL, MariaDB, SQLite) is refused for any target outside its own family.
func dateArithStep(from, to keywords.SQLDialect) (step, bool) {
	switch {
	case dateNumeric(from):
		if from == to || (mysqlFamily(from) && mysqlFamily(to)) {
			return step{}, false
		}
		return exprStep(isDateArith(from), func(e ast.Expression) (ast.Expression, error) {
			if b, ok := dateArithOperands(e, from); ok {
				// A translated shift already uses the target's interval syntax.
				if product, ok := b.Right.(*ast.BinaryExpression); ok && to == keywords.DialectPostgreSQL && product.Operator == "*" && isIntervalOperand(product.Right) {
					return e, nil
				}
				if interval, ok := b.Right.(*ast.FunctionCall); ok && to == keywords.DialectOracle && interval.NameQuote == 0 && interval.Name == "NUMTODSINTERVAL" {
					return e, nil
				}
				return nil, fmt.Errorf("%s date arithmetic %s is numeric arithmetic on the date in %s (DATE '2026-12-31' + 1 is %s) and cannot be transpiled to %s; use an explicit date function",
					from, b.Operator, from, numericDateExample(from), to)
			}
			return e, nil
		}), true
	case DateAddsDays(from):
		switch to {
		case keywords.DialectSQLServer, keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectSQLite:
		default:
			return step{}, false
		}
		pred := isDateArith(from)
		if dateNumeric(to) {
			proven := pred
			pred = func(n ast.Node) bool {
				e, ok := n.(ast.Expression)
				return proven(n) || (ok && dateEvidentArith(e, from))
			}
		}
		if !dateNumeric(to) {
			return exprStep(pred, func(e ast.Expression) (ast.Expression, error) {
				return rewriteDateArith(e, from, to)
			}), true
		}
		// A lambda body (ClickHouse x -> x + 1) is left to the lambda
		// refusal: no target here has lambdas.
		return step{pred: pred, apply: func(stmt ast.Statement) error {
			lambdaBody := lambdaNodes(stmt)
			return rewriteExprs(stmt, func(e ast.Expression) (ast.Expression, error) {
				if _, ok := lambdaBody[e]; ok {
					return e, nil
				}
				return rewriteDateArith(e, from, to)
			})
		}}, true
	}
	return step{}, false
}

// lambdaNodes returns the expressions inside the lambdas of stmt, or nil.
func lambdaNodes(stmt ast.Statement) map[ast.Expression]struct{} {
	var in map[ast.Expression]struct{}
	ast.Inspect(stmt, func(n ast.Node) bool {
		b, ok := n.(*ast.BinaryExpression)
		if !ok || b == nil || !b.Lambda {
			return true
		}
		if in == nil {
			in = map[ast.Expression]struct{}{}
		}
		ast.Inspect(b, func(m ast.Node) bool {
			if e, ok := m.(ast.Expression); ok {
				in[e] = struct{}{}
			}
			return true
		})
		return false
	})
	return in
}

// dateEvidentArith reports whether e is a + or - (no INTERVAL operand) with
// an operand the tree shows to be a date, a timestamp or a time that is not a
// DATE it can rewrite (isDateTyped): date + n adds days in from, and MySQL,
// MariaDB and SQLite would read it as a number.
func dateEvidentArith(e ast.Expression, from keywords.SQLDialect) bool {
	b, ok := e.(*ast.BinaryExpression)
	if !ok || b == nil || (b.Operator != "+" && b.Operator != "-") || b.CustomOp != nil || b.Not ||
		isIntervalOperand(b.Left) || isIntervalOperand(b.Right) {
		return false
	}
	return dateEvident(b.Left, from) || dateEvident(b.Right, from)
}

// dateEvident reports whether the tree shows e to be a date, a timestamp or a
// time in from: a typed literal or a cast of a date or time type, the current
// date or time, a call that returns one, and MIN, MAX, COALESCE, CASE, ... of
// those. A column, parameter or subquery proves nothing: the tree has no
// schema, so d + 1 over a DATE column is copied (see CLI_GUIDE).
func dateEvident(e ast.Expression, from keywords.SQLDialect) bool {
	switch x := unparen(e).(type) {
	case *ast.TypedLiteral:
		return x != nil && dateTimeType(x.TypeName)
	case *ast.CastExpression:
		if x == nil || x.TypeAsString {
			return false
		}
		base, _, _ := splitType(x.Type)
		return dateTimeType(base)
	case *ast.Identifier:
		return x != nil && x.Table == "" && !x.Quoted && x.QuoteStyle == 0 && currentTimeWords[strings.ToUpper(x.Name)]
	case *ast.CaseExpression:
		if x == nil {
			return false
		}
		for _, w := range x.WhenClauses {
			if dateEvident(w.Result, from) || isDateTyped(w.Result, from) {
				return true
			}
		}
		return x.ElseClause != nil && (dateEvident(x.ElseClause, from) || isDateTyped(x.ElseClause, from))
	case *ast.FunctionCall:
		if x == nil {
			return false
		}
		name := strings.ToUpper(x.Name)
		if dateFunctions[name] {
			return true
		}
		if valueFunctions[name] {
			for _, a := range x.Arguments {
				if dateEvident(a, from) || isDateTyped(a, from) {
					return true
				}
			}
		}
	}
	return false
}

// currentTimeWords are the current date and time written without parentheses.
var currentTimeWords = map[string]bool{
	"CURRENT_DATE": true, "CURRENT_TIMESTAMP": true, "CURRENT_TIME": true, "LOCALTIMESTAMP": true,
	"LOCALTIME": true, "SYSDATE": true, "SYSTIMESTAMP": true,
}

// dateFunctions return a date, a timestamp or a time in the source dialects
// where date + n adds days.
var dateFunctions = map[string]bool{
	"NOW": true, "CURRENT_DATE": true, "CURRENT_TIMESTAMP": true, "CURRENT_TIME": true, "LOCALTIMESTAMP": true,
	"LOCALTIME": true, "CURRENT_DATETIME": true, "SYSDATE": true, "SYSTIMESTAMP": true, "GETDATE": true,
	"STATEMENT_TIMESTAMP": true, "TRANSACTION_TIMESTAMP": true, "CLOCK_TIMESTAMP": true,
	"TO_DATE": true, "TO_TIMESTAMP": true, "TO_TIMESTAMP_TZ": true, "TO_TIMESTAMP_NTZ": true, "TO_TIMESTAMP_LTZ": true,
	"MAKE_DATE": true, "MAKE_TIMESTAMP": true, "MAKE_TIMESTAMPTZ": true, "DATE_TRUNC": true,
	"ADD_MONTHS": true, "LAST_DAY": true, "NEXT_DAY": true, "DATEADD": true, "DATE_ADD": true, "DATE_SUB": true,
	"DATE_FROM_PARTS": true, "TIMESTAMP_FROM_PARTS": true, "PARSE_DATE": true, "PARSE_TIMESTAMP": true,
	"TODAY": true, "YESTERDAY": true, "NOW64": true, "TODATE": true, "TODATETIME": true, "TODATETIME64": true,
	"TOSTARTOFDAY": true, "TOSTARTOFWEEK": true, "TOMONDAY": true, "TOSTARTOFMONTH": true,
	"TOSTARTOFQUARTER": true, "TOSTARTOFYEAR": true,
}

// dateTimeType reports whether the type name is a date, time or timestamp
// type in any of the dialects.
func dateTimeType(name string) bool {
	n := strings.ToUpper(strings.TrimSpace(name))
	for _, p := range []string{"DATE", "TIME", "SMALLDATETIME"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// valueFunctions return one of their arguments: a date when an argument is
// one.
var valueFunctions = map[string]bool{
	"MIN": true, "MAX": true, "ANY_VALUE": true, "COALESCE": true, "NULLIF": true, "NVL": true,
	"IFNULL": true, "GREATEST": true, "LEAST": true, "FIRST_VALUE": true, "LAST_VALUE": true,
	"NTH_VALUE": true, "LAG": true, "LEAD": true,
}

func numericDateExample(d keywords.SQLDialect) string {
	if d == keywords.DialectSQLite {
		return "2027"
	}
	return "20261232"
}

func isDateArith(from keywords.SQLDialect) func(ast.Node) bool {
	return func(n ast.Node) bool {
		e, ok := n.(ast.Expression)
		if !ok {
			return false
		}
		_, ok = dateArithOperands(e, from)
		return ok
	}
}

// dateArithOperands returns e as a + or - with at least one operand the tree
// proves to be a DATE and no INTERVAL operand (handled by the interval rules).
func dateArithOperands(e ast.Expression, from keywords.SQLDialect) (*ast.BinaryExpression, bool) {
	b, ok := e.(*ast.BinaryExpression)
	if !ok || b == nil || (b.Operator != "+" && b.Operator != "-") || b.CustomOp != nil || b.Not {
		return nil, false
	}
	if isIntervalOperand(b.Left) || isIntervalOperand(b.Right) {
		return nil, false
	}
	return b, isDateTyped(b.Left, from) || isDateTyped(b.Right, from)
}

func isIntervalOperand(e ast.Expression) bool {
	switch x := unparen(e).(type) {
	case *ast.IntervalExpression:
		return x != nil
	case *ast.TypedLiteral:
		return x != nil && !strings.EqualFold(x.TypeName, "DATE")
	}
	return false
}

func unparen(e ast.Expression) ast.Expression {
	for {
		p, ok := e.(*ast.ParenthesizedExpression)
		if !ok || p == nil {
			return e
		}
		e = p.Expr
	}
}

// isDateTyped reports whether the tree proves e is a DATE in from.
func isDateTyped(e ast.Expression, from keywords.SQLDialect) bool {
	switch x := unparen(e).(type) {
	case *ast.Identifier:
		return x != nil && x.Table == "" && !x.Quoted && x.QuoteStyle == 0 && strings.EqualFold(x.Name, "CURRENT_DATE") &&
			from != keywords.DialectOracle // Oracle CURRENT_DATE carries the time of day
	case *ast.TypedLiteral:
		return x != nil && strings.EqualFold(x.TypeName, "DATE")
	case *ast.CastExpression:
		return x != nil && !x.TypeAsString && strings.EqualFold(strings.TrimSpace(x.Type), "DATE") &&
			from != keywords.DialectOracle // Oracle DATE carries a time of day
	case *ast.FunctionCall:
		if x == nil || len(x.Arguments) != 0 || x.Over != nil {
			return false
		}
		switch strings.ToUpper(x.Name) {
		case "CURRENT_DATE":
			return from != keywords.DialectOracle // no such call there
		case "CURDATE":
			return mysqlFamily(from)
		case "TODAY":
			return from == keywords.DialectClickHouse
		}
	}
	return false
}

// integerTypes are the cast targets that make an operand a whole number.
var integerTypes = map[string]bool{
	"INT": true, "INTEGER": true, "BIGINT": true, "SMALLINT": true, "TINYINT": true, "MEDIUMINT": true,
	"INT2": true, "INT4": true, "INT8": true, "INT64": true, "SIGNED": true, "SIGNED INTEGER": true,
}

// isIntegerTyped reports whether the tree proves e is a whole number: an
// integer literal, a cast to an integer type, or +, -, *, %, >> and unary minus
// of those. Division is excluded: it is not integral in every dialect.
func isIntegerTyped(e ast.Expression) bool {
	switch x := unparen(e).(type) {
	case *ast.LiteralValue:
		return x != nil && strings.EqualFold(x.Type, "int")
	case *ast.UnaryExpression:
		return x != nil && (x.Operator == ast.Minus || x.Operator == ast.Plus) && isIntegerTyped(x.Expr)
	case *ast.CastExpression:
		if x == nil || x.TypeAsString {
			return false
		}
		base, _, ok := splitType(x.Type)
		return ok && integerTypes[strings.ToUpper(base)]
	case *ast.BinaryExpression:
		return x != nil && x.CustomOp == nil && (x.Operator == "+" || x.Operator == "-" || x.Operator == "*" || x.Operator == "%" || x.Operator == ">>") &&
			isIntegerTyped(x.Left) && isIntegerTyped(x.Right)
	}
	return false
}

func rewriteDateArith(e ast.Expression, from, to keywords.SQLDialect) (ast.Expression, error) {
	b, ok := e.(*ast.BinaryExpression)
	if !ok || b == nil || (b.Operator != "+" && b.Operator != "-") || b.CustomOp != nil || b.Not ||
		isIntervalOperand(b.Left) || isIntervalOperand(b.Right) {
		return e, nil
	}
	// Operands are rewritten first, so an operand that was date ± n is
	// already the target's day-adding call.
	leftDate := isDateTyped(b.Left, from) || isAddedDate(b.Left, to)
	rightDate := isDateTyped(b.Right, from) || isAddedDate(b.Right, to)
	if !leftDate && !rightDate && (!dateNumeric(to) || !dateEvidentArith(b, from)) {
		return e, nil
	}
	switch {
	case leftDate && rightDate && b.Operator == "-":
		return DateDiff(b.Left, b.Right, to), nil
	case leftDate && isIntegerTyped(b.Right):
		return AddDays(b.Left, b.Right, b.Operator == "-", to), nil
	case rightDate && b.Operator == "+" && isIntegerTyped(b.Left):
		return AddDays(b.Right, b.Left, false, to), nil
	}
	if !leftDate && !rightDate {
		// Neither operand is a DATE the rewrite can prove, but one is a date
		// or time (see dateEvidentArith).
		return nil, fmt.Errorf("%s with a date or time operand cannot be transpiled to %s: %s does date arithmetic here (DATE '2026-12-31' + 1 is 2027-01-01), %s reads the date as a number (%s); write CAST(d AS DATE) + n, which is rewritten, or use an explicit date function",
			exprSQL(b), to, from, to, numericDateExample(to))
	}
	return nil, fmt.Errorf("date arithmetic %s with an operand of unknown type cannot be transpiled to %s: %s adds days to a date only for a whole number; cast the operand to INTEGER or use an explicit date function",
		b.Operator, to, from)
}

func exprSQL(e ast.Expression) string {
	if s, ok := e.(interface{ SQL() string }); ok && s != nil {
		return s.SQL()
	}
	return "this arithmetic"
}

// isAddedDate reports whether e is a date that AddDays built for the target
// to: DATEADD(day, n, d), DATE_ADD or DATE_SUB(d, INTERVAL n DAY), or
// DATE(d, modifier).
func isAddedDate(e ast.Expression, to keywords.SQLDialect) bool {
	f, ok := unparen(e).(*ast.FunctionCall)
	if !ok || f == nil || f.Over != nil {
		return false
	}
	switch to {
	case keywords.DialectSQLServer:
		if len(f.Arguments) != 3 || !strings.EqualFold(f.Name, "DATEADD") {
			return false
		}
		unit, ok := f.Arguments[0].(*ast.Identifier)
		return ok && unit != nil && strings.EqualFold(unit.Name, "day")
	case keywords.DialectMySQL, keywords.DialectMariaDB:
		if len(f.Arguments) != 2 || (!strings.EqualFold(f.Name, "DATE_ADD") && !strings.EqualFold(f.Name, "DATE_SUB")) {
			return false
		}
		iv, ok := f.Arguments[1].(*ast.IntervalExpression)
		return ok && iv != nil && strings.EqualFold(iv.Unit, "DAY")
	case keywords.DialectSQLite:
		return len(f.Arguments) == 2 && strings.EqualFold(f.Name, "DATE")
	}
	return false
}

// AddDays returns date + n days (date - n days when minus) for the target.
func AddDays(date, n ast.Expression, minus bool, to keywords.SQLDialect) ast.Expression {
	switch to {
	case keywords.DialectSQLServer:
		if minus {
			n = negateAmount(n)
		}
		return &ast.FunctionCall{Name: "DATEADD", Arguments: []ast.Expression{identNamed("day"), n, date}}
	case keywords.DialectSQLite:
		if minus {
			n = negateAmount(n)
		}
		var mod ast.Expression
		if lit, ok := unparen(n).(*ast.LiteralValue); ok && lit != nil {
			s := fmt.Sprint(lit.Value)
			if !strings.HasPrefix(s, "-") {
				s = "+" + strings.TrimPrefix(s, "+")
			}
			mod = strLit(s + " days")
		} else {
			mod = &ast.BinaryExpression{Left: &ast.ParenthesizedExpression{Expr: n}, Operator: "||", Right: strLit(" days")}
		}
		return &ast.FunctionCall{Name: "DATE", Arguments: []ast.Expression{sqliteDateArg(date), mod}}
	}
	// MySQL, MariaDB.
	name := "DATE_ADD"
	if minus {
		name = "DATE_SUB"
	}
	amount := n
	if _, simple := n.(*ast.LiteralValue); !simple {
		if _, paren := n.(*ast.ParenthesizedExpression); !paren {
			amount = &ast.ParenthesizedExpression{Expr: n}
		}
	}
	return &ast.FunctionCall{Name: name, Arguments: []ast.Expression{date, &ast.IntervalExpression{ValueExpr: amount, Unit: "DAY", Value: "DAY"}}}
}

// DateDiff returns the whole days from b to a (a - b) for the target.
func DateDiff(a, b ast.Expression, to keywords.SQLDialect) ast.Expression {
	switch to {
	case keywords.DialectSQLServer:
		return &ast.FunctionCall{Name: "DATEDIFF", Arguments: []ast.Expression{identNamed("day"), b, a}}
	case keywords.DialectSQLite:
		return &ast.CastExpression{Expr: &ast.BinaryExpression{
			Left:     &ast.FunctionCall{Name: "JULIANDAY", Arguments: []ast.Expression{sqliteDateArg(a)}},
			Operator: "-",
			Right:    &ast.FunctionCall{Name: "JULIANDAY", Arguments: []ast.Expression{sqliteDateArg(b)}},
		}, Type: "INTEGER"}
	}
	return &ast.FunctionCall{Name: "DATEDIFF", Arguments: []ast.Expression{a, b}}
}

// sqliteDateArg spells a DATE literal as the ISO text SQLite stores dates as.
func sqliteDateArg(e ast.Expression) ast.Expression {
	switch x := unparen(e).(type) {
	case *ast.TypedLiteral:
		if x != nil && strings.EqualFold(x.TypeName, "DATE") {
			return strLit(x.Value)
		}
	case *ast.CastExpression:
		// CAST(x AS DATE) is a number in SQLite (CAST('2026-02-28' AS DATE)
		// is 2026); its date functions read the text itself.
		if x != nil && !x.TypeAsString && strings.EqualFold(strings.TrimSpace(x.Type), "DATE") {
			return x.Expr
		}
	}
	return e
}
