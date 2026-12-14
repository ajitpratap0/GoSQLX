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

// dateAddsDays reports whether date + n adds n days in d. MySQL, MariaDB and
// SQLite instead do numeric arithmetic on the date (DATE '2026-12-31' + 1 is
// 20261232 in MySQL and 2027 in SQLite); SQL Server rejects date + int.
func dateAddsDays(d keywords.SQLDialect) bool {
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
				return nil, fmt.Errorf("%s date arithmetic %s is numeric arithmetic on the date in %s (DATE '2026-12-31' + 1 is %s) and cannot be transpiled to %s; use an explicit date function",
					from, b.Operator, from, numericDateExample(from), to)
			}
			return e, nil
		}), true
	case dateAddsDays(from):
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
		if x == nil || x.TypeAsString || x.StaticMember {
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
		return x != nil && !x.TypeAsString && !x.StaticMember && strings.EqualFold(strings.TrimSpace(x.Type), "DATE") &&
			from != keywords.DialectOracle // Oracle DATE carries a time of day
	case *ast.FunctionCall:
		if x == nil || len(x.Arguments) != 0 || x.Over != nil {
			return false
		}
		switch strings.ToUpper(x.Name) {
		case "CURRENT_DATE", "CURDATE":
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
// integer literal, a cast to an integer type, or +, -, *, % and unary minus
// of those. Division is excluded: it is not integral in every dialect.
func isIntegerTyped(e ast.Expression) bool {
	switch x := unparen(e).(type) {
	case *ast.LiteralValue:
		return x != nil && strings.EqualFold(x.Type, "int")
	case *ast.UnaryExpression:
		return x != nil && (x.Operator == ast.Minus || x.Operator == ast.Plus) && isIntegerTyped(x.Expr)
	case *ast.CastExpression:
		if x == nil || x.TypeAsString || x.StaticMember {
			return false
		}
		base, _, ok := splitType(x.Type)
		return ok && integerTypes[strings.ToUpper(base)]
	case *ast.BinaryExpression:
		return x != nil && x.CustomOp == nil && (x.Operator == "+" || x.Operator == "-" || x.Operator == "*" || x.Operator == "%") &&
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
		return dateDiff(b.Left, b.Right, to), nil
	case leftDate && isIntegerTyped(b.Right):
		return addDays(b.Left, b.Right, b.Operator == "-", to), nil
	case rightDate && b.Operator == "+" && isIntegerTyped(b.Left):
		return addDays(b.Right, b.Left, false, to), nil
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

// isAddedDate reports whether e is a date that addDays built for the target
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

// addDays returns date + n days (date - n days when minus) for the target.
func addDays(date, n ast.Expression, minus bool, to keywords.SQLDialect) ast.Expression {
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

// dateDiff returns the whole days from b to a (a - b) for the target.
func dateDiff(a, b ast.Expression, to keywords.SQLDialect) ast.Expression {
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

// intDivStep returns the rewrite of the integer division operator DIV of
// MySQL, MariaDB and ClickHouse for a target without it. DIV truncates toward
// zero, also for decimal operands (7.5 DIV 2 = 3, -7 DIV 2 = -3):
//
//	PostgreSQL, BigQuery:        DIV(a, b)
//	SQL Server:                  a / b for whole-number operands, else CAST(a / b AS BIGINT)
//	Oracle, Snowflake, Redshift: TRUNC(a / b)
//	SQLite:                      CAST(a / b AS INTEGER)
//
// Division by zero still differs: MySQL returns NULL, the others raise an
// error (SQLite returns NULL).
func intDivStep(from, to keywords.SQLDialect) (step, bool) {
	if !hasDiv(from) || hasDiv(to) {
		return step{}, false
	}
	switch to {
	case keywords.DialectPostgreSQL, keywords.DialectBigQuery, keywords.DialectSQLServer,
		keywords.DialectOracle, keywords.DialectSnowflake, keywords.DialectRedshift, keywords.DialectSQLite:
	default:
		return step{}, false
	}
	return exprStep(isDiv, func(e ast.Expression) (ast.Expression, error) {
		b, ok := e.(*ast.BinaryExpression)
		if !ok || !isDiv(b) {
			return e, nil
		}
		quot := &ast.BinaryExpression{Left: b.Left, Operator: "/", Right: b.Right, Pos: b.Pos}
		switch to {
		case keywords.DialectPostgreSQL, keywords.DialectBigQuery:
			return &ast.FunctionCall{Name: "DIV", Arguments: []ast.Expression{b.Left, b.Right}, Pos: b.Pos}, nil
		case keywords.DialectSQLServer:
			if isIntegerTyped(b.Left) && isIntegerTyped(b.Right) {
				return quot, nil
			}
			return &ast.CastExpression{Expr: quot, Type: "BIGINT"}, nil
		case keywords.DialectSQLite:
			return &ast.CastExpression{Expr: quot, Type: "INTEGER"}, nil
		}
		return &ast.FunctionCall{Name: "TRUNC", Arguments: []ast.Expression{quot}, Pos: b.Pos}, nil
	}), true
}

// intSlashStep returns the rewrite of / between two whole-number operands
// from a dialect where it truncates (PostgreSQL, SQL Server, SQLite, Redshift:
// 7 / 2 is 3, -7 / 2 is -3) to one where it divides exactly (MySQL, MariaDB,
// Oracle, ClickHouse, Snowflake, BigQuery: 3.5):
//
//	MySQL, MariaDB, ClickHouse: a DIV b
//	Oracle, Snowflake:          TRUNC(a / b)
//	BigQuery:                   DIV(a, b)
//
// An operand of unknown type, such as a column, is left as written: the tree
// cannot tell an integer column from a decimal one.
func intSlashStep(from, to keywords.SQLDialect) (step, bool) {
	if !slashTruncates(from) || !slashExact(to) {
		return step{}, false
	}
	return exprStep(isIntSlash, func(e ast.Expression) (ast.Expression, error) {
		b, ok := e.(*ast.BinaryExpression)
		if !ok || !isIntSlash(b) {
			return e, nil
		}
		switch to {
		case keywords.DialectOracle, keywords.DialectSnowflake:
			return &ast.FunctionCall{Name: "TRUNC", Arguments: []ast.Expression{b}, Pos: b.Pos}, nil
		case keywords.DialectBigQuery:
			return &ast.FunctionCall{Name: "DIV", Arguments: []ast.Expression{b.Left, b.Right}, Pos: b.Pos}, nil
		}
		b.Operator = "DIV"
		return b, nil
	}), true
}

// slashTruncates reports whether / of two integers truncates in d (7 / 2 is
// 3): PostgreSQL, SQL Server and SQLite (checked on the engines) and Redshift
// (documented).
func slashTruncates(d keywords.SQLDialect) bool {
	switch d {
	case keywords.DialectPostgreSQL, keywords.DialectSQLServer, keywords.DialectSQLite, keywords.DialectRedshift:
		return true
	}
	return false
}

// slashExact reports whether / of two integers divides exactly in d (7 / 2 is
// 3.5): MySQL, MariaDB, Oracle and ClickHouse (checked on the engines),
// Snowflake and BigQuery (documented).
func slashExact(d keywords.SQLDialect) bool {
	switch d {
	case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectOracle, keywords.DialectClickHouse,
		keywords.DialectSnowflake, keywords.DialectBigQuery:
		return true
	}
	return false
}

// exactSlashStep returns the rewrite of / between two whole-number operands
// from a dialect where it divides exactly (slashExact: 7 / 2 is 3.5) to one
// where it truncates (slashTruncates: 3). The dividend is made a decimal (a
// float in SQLite) first, so the target divides exactly too:
//
//	MySQL:      SELECT 7 / 2
//	PostgreSQL: SELECT 7 * 1.0 / 2
//
// It runs before intDivStep, whose SQL Server and SQLite forms of a DIV b are
// a / b and must keep truncating. An operand of unknown type, such as a
// column, is left as written: the tree cannot tell an integer column from a
// decimal one.
func exactSlashStep(from, to keywords.SQLDialect) (step, bool) {
	if !slashExact(from) || !slashTruncates(to) {
		return step{}, false
	}
	whole := func(e ast.Expression) bool {
		if isIntegerTyped(e) {
			return true
		}
		// a DIV b is a whole number in MySQL, MariaDB and ClickHouse.
		b, ok := unparen(e).(*ast.BinaryExpression)
		return ok && hasDiv(from) && isDiv(b)
	}
	pred := func(n ast.Node) bool {
		b, ok := n.(*ast.BinaryExpression)
		return ok && b != nil && b.CustomOp == nil && !b.Not && b.Operator == "/" && whole(b.Left) && whole(b.Right)
	}
	return exprStep(pred, func(e ast.Expression) (ast.Expression, error) {
		b, ok := e.(*ast.BinaryExpression)
		if !ok || !pred(b) {
			return e, nil
		}
		// A multiplicative left operand (2 * 3 / 4) associates the same way
		// with * 1.0 appended; anything else is parenthesized.
		left := b.Left
		if lb, bin := left.(*ast.BinaryExpression); bin && !multiplicative(lb) {
			left = &ast.ParenthesizedExpression{Expr: left}
		}
		b.Left = &ast.BinaryExpression{Left: left, Operator: "*", Right: &ast.LiteralValue{Value: "1.0", Type: "float"}}
		return b, nil
	}), true
}

func multiplicative(b *ast.BinaryExpression) bool {
	switch strings.ToUpper(b.Operator) {
	case "*", "/", "%", "DIV", "MOD":
		return b.CustomOp == nil && !b.Not
	}
	return false
}

// isIntSlash reports whether n is a / whose operands are both whole numbers.
func isIntSlash(n ast.Node) bool {
	b, ok := n.(*ast.BinaryExpression)
	return ok && b != nil && b.CustomOp == nil && !b.Not && b.Operator == "/" &&
		isWhole(b.Left) && isWhole(b.Right)
}

// isWhole reports whether e is a whole number in a dialect where / truncates:
// an integer-typed operand or a quotient of two, either as written or as
// intSlashStep rewrote it (a DIV b, TRUNC(a / b), DIV(a, b)), since operands
// are rewritten first.
func isWhole(e ast.Expression) bool {
	if isIntegerTyped(e) {
		return true
	}
	switch x := unparen(e).(type) {
	case *ast.BinaryExpression:
		return x != nil && x.CustomOp == nil && !x.Not && (x.Operator == "/" || x.Operator == "DIV") &&
			isWhole(x.Left) && isWhole(x.Right)
	case *ast.FunctionCall:
		if x == nil || x.Over != nil {
			return false
		}
		if len(x.Arguments) == 2 && strings.EqualFold(x.Name, "DIV") {
			return isWhole(x.Arguments[0]) && isWhole(x.Arguments[1])
		}
		return len(x.Arguments) == 1 && strings.EqualFold(x.Name, "TRUNC") && isIntSlash(x.Arguments[0])
	}
	return false
}

func hasDiv(d keywords.SQLDialect) bool {
	return mysqlFamily(d) || d == keywords.DialectClickHouse
}

func isDiv(n ast.Node) bool {
	b, ok := n.(*ast.BinaryExpression)
	return ok && b != nil && b.CustomOp == nil && strings.EqualFold(b.Operator, "DIV")
}

// mysqlCastStep returns the rewrite of CAST target types MySQL 8.4 or
// MariaDB 11 reject (checked on both engines) to the type with the source's
// meaning, refusing the ones without one:
//
//	INT, INTEGER, BIGINT, SMALLINT, TINYINT -> SIGNED (MariaDB keeps INT and INTEGER)
//	VARCHAR(n) -> CHAR(n) (MariaDB keeps VARCHAR(n)); VARCHAR, TEXT -> CHAR
//	NUMERIC(p,s) -> DECIMAL(p,s); a bare NUMERIC or DECIMAL takes the source's default precision
//	REAL, FLOAT, DOUBLE PRECISION -> FLOAT or DOUBLE by the source's width
//	TIMESTAMP[(p)] -> DATETIME(6) (or DATETIME(p)): PostgreSQL keeps microseconds
//	BOOLEAN, TIMESTAMP WITH TIME ZONE, JSON (MariaDB) -> refused
//
// Other types are left as written. MySQL and MariaDB round the dropped digits
// of an integer or DECIMAL(p,s) cast (CAST(3.7 AS SIGNED) is 4); where the
// source truncates them (integer casts in SQL Server, ClickHouse and SQLite,
// Decimal casts in ClickHouse: 3), the operand is truncated first:
//
//	SQL Server: SELECT CAST(x AS INT)
//	MySQL:      SELECT CAST(TRUNCATE(x, 0) AS SIGNED)
func mysqlCastStep(from, to keywords.SQLDialect) step {
	return exprStep(isCast, func(e ast.Expression) (ast.Expression, error) {
		c, ok := e.(*ast.CastExpression)
		if !ok || c == nil || c.TypeAsString || c.StaticMember {
			return e, nil
		}
		t, scale, err := mysqlCastType(c.Type, from, to)
		if err != nil {
			return nil, err
		}
		c.Type = t
		if scale >= 0 && !isIntegerTyped(c.Expr) && !integerText(c.Expr) {
			c.Expr = &ast.FunctionCall{Name: "TRUNCATE", Arguments: []ast.Expression{c.Expr, intLit(scale)}}
		}
		return e, nil
	})
}

// integerText reports whether e is a string literal holding a whole number,
// which every engine casts to that number without rounding (TRUNCATE would
// read it as a double and lose digits past 2^53).
func integerText(e ast.Expression) bool {
	lit, ok := unparen(e).(*ast.LiteralValue)
	if !ok || lit == nil || !strings.EqualFold(lit.Type, "string") {
		return false
	}
	v, _ := lit.Value.(string)
	v = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(v), "-"), "+")
	if v == "" {
		return false
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// castTruncatesInteger lists the sources whose CAST to an integer type drops
// the fraction (CAST(3.7 AS INT) is 3, CAST(-3.5 AS INT) is -3); PostgreSQL,
// Oracle, MySQL and MariaDB round it (4, -4).
func castTruncatesInteger(d keywords.SQLDialect) bool {
	switch d {
	case keywords.DialectSQLServer, keywords.DialectClickHouse, keywords.DialectSQLite:
		return true
	}
	return false
}

// decimalScale returns the scale of the DECIMAL type argument "p, s" (0 for
// "p"), or -1 when it is not a number.
func decimalScale(arg string) int {
	_, s, found := strings.Cut(arg, ",")
	if !found {
		return 0
	}
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 2 {
		return -1
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return -1
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// float4Real lists the sources whose REAL is a 4-byte float; elsewhere (MySQL,
// SQLite, Snowflake, Oracle) REAL is double precision.
func float4Real(d keywords.SQLDialect) bool {
	switch d {
	case keywords.DialectPostgreSQL, keywords.DialectSQLServer, keywords.DialectRedshift, keywords.DialectClickHouse:
		return true
	}
	return false
}

// decimalDefault is the precision of DECIMAL / NUMERIC written without one in
// the source dialect, or "" when it has none MySQL can hold (PostgreSQL's
// unconstrained numeric keeps every digit; MySQL's bare DECIMAL is (10,0)).
// Oracle's bare DECIMAL and NUMERIC are NUMBER(38,0) (its bare NUMBER keeps
// every digit, see mysqlCastType); ClickHouse's bare Decimal is Decimal(10,0).
func decimalDefault(d keywords.SQLDialect) string {
	switch d {
	case keywords.DialectSQLServer, keywords.DialectRedshift:
		return "(18,0)"
	case keywords.DialectSnowflake, keywords.DialectOracle:
		return "(38,0)"
	case keywords.DialectClickHouse:
		return "(10,0)"
	case keywords.DialectBigQuery:
		return "(38,9)"
	case keywords.DialectMySQL, keywords.DialectMariaDB:
		return "(10,0)"
	}
	return ""
}

// mysqlCastType returns the MySQL or MariaDB spelling of the CAST target type
// typ and, when the source truncates the digits that type drops while the
// target rounds them, the scale to truncate the operand to first (-1: none).
func mysqlCastType(typ string, from, to keywords.SQLDialect) (string, int, error) {
	t, err := mysqlCastTypeName(typ, from, to)
	if err != nil {
		return "", -1, err
	}
	base, _, _ := splitType(typ)
	word := strings.Join(strings.Fields(strings.ToUpper(base)), " ")
	switch word {
	case "INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "MEDIUMINT", "INT2", "INT4", "INT8", "INT64",
		"SIGNED INTEGER", "INT UNSIGNED", "INTEGER UNSIGNED", "BIGINT UNSIGNED", "SMALLINT UNSIGNED",
		"TINYINT UNSIGNED", "MEDIUMINT UNSIGNED", "UNSIGNED INTEGER":
		if castTruncatesInteger(from) {
			return t, 0, nil
		}
	case "NUMERIC", "DECIMAL", "DEC", "NUMBER":
		// ClickHouse truncates to the scale (CAST(1.555 AS Decimal(10, 2)) is
		// 1.55); SQL Server, PostgreSQL and Oracle round like MySQL (1.56).
		if from == keywords.DialectClickHouse {
			_, arg, _ := splitType(t)
			if sc := decimalScale(arg); sc >= 0 {
				return t, sc, nil
			}
		}
	}
	return t, -1, nil
}

func mysqlCastTypeName(typ string, from, to keywords.SQLDialect) (string, error) {
	base, arg, ok := splitType(typ)
	if !ok {
		return typ, nil
	}
	word := strings.Join(strings.Fields(strings.ToUpper(base)), " ")
	refuse := func(why string) (string, error) {
		return "", fmt.Errorf("CAST(... AS %s) cannot be transpiled to %s: %s", strings.TrimSpace(typ), to, why)
	}
	mariadb := to == keywords.DialectMariaDB
	switch word {
	case "INT", "INTEGER":
		if mariadb {
			return typ, nil
		}
		return "SIGNED", nil
	case "BIGINT", "SMALLINT", "TINYINT", "MEDIUMINT", "INT2", "INT4", "INT8", "INT64", "SIGNED INTEGER":
		return "SIGNED", nil
	case "INT UNSIGNED", "INTEGER UNSIGNED", "BIGINT UNSIGNED", "SMALLINT UNSIGNED", "TINYINT UNSIGNED",
		"MEDIUMINT UNSIGNED", "UNSIGNED INTEGER":
		return "UNSIGNED", nil
	case "VARCHAR":
		if arg == "" {
			return "CHAR", nil
		}
		if mariadb {
			return typ, nil
		}
		return "CHAR(" + arg + ")", nil
	case "CHARACTER VARYING", "NVARCHAR", "VARCHAR2", "NVARCHAR2", "STRING":
		if arg == "" || strings.EqualFold(arg, "MAX") {
			return "CHAR", nil
		}
		return "CHAR(" + arg + ")", nil
	case "TEXT", "NTEXT", "CLOB", "NCLOB", "TINYTEXT", "MEDIUMTEXT", "LONGTEXT":
		return "CHAR", nil
	case "NUMERIC", "DECIMAL", "DEC", "NUMBER":
		if word == "DECIMAL" && mysqlFamily(from) {
			return typ, nil
		}
		if from == keywords.DialectSQLite {
			return refuse(fmt.Sprintf("sqlite %s keeps every digit whatever precision is written (CAST(1.555 AS DECIMAL(10,2)) is 1.555), while %s DECIMAL rounds to its scale", word, to))
		}
		if word == "NUMBER" && arg == "" && from == keywords.DialectOracle {
			return refuse(fmt.Sprintf("oracle NUMBER without a precision keeps every digit, while %s DECIMAL rounds to DECIMAL(10,0); give the precision and scale", to))
		}
		if arg != "" {
			return "DECIMAL(" + arg + ")", nil
		}
		if def := decimalDefault(from); def != "" {
			return "DECIMAL" + def, nil
		}
		return refuse(fmt.Sprintf("%s %s without a precision keeps every digit, while %s DECIMAL rounds to DECIMAL(10,0); give the precision and scale", from, word, to))
	case "REAL":
		if float4Real(from) {
			return "FLOAT", nil
		}
		return "DOUBLE", nil
	case "FLOAT":
		if arg != "" || mysqlFamily(from) || from == keywords.DialectClickHouse {
			return typ, nil
		}
		return "DOUBLE", nil // FLOAT is double precision in the other sources
	case "DOUBLE PRECISION", "FLOAT8", "FLOAT64", "DOUBLE":
		return "DOUBLE", nil
	case "FLOAT4", "FLOAT32":
		return "FLOAT", nil
	case "TIMESTAMP", "TIMESTAMP WITHOUT TIME ZONE":
		if from == keywords.DialectSQLServer && word == "TIMESTAMP" {
			return refuse("SQL Server TIMESTAMP is a row version, not a date and time")
		}
		if arg == "" {
			return "DATETIME(6)", nil
		}
		return "DATETIME(" + arg + ")", nil
	case "TIMESTAMP WITH TIME ZONE", "TIMESTAMPTZ", "TIMESTAMP_TZ", "TIMESTAMP_LTZ", "DATETIMEOFFSET":
		return refuse("it has no time-zone-aware type")
	case "BOOLEAN", "BOOL", "BIT":
		return refuse("it has no boolean cast; compare the value instead, e.g. (x <> 0)")
	case "JSON":
		if mariadb {
			return refuse("MariaDB has no JSON cast")
		}
		return typ, nil
	}
	return typ, nil
}

// oracleCurrentDateStep spells another dialect's CURRENT_DATE (today, a day)
// as TRUNC(CURRENT_DATE) for Oracle, whose CURRENT_DATE carries the time of
// day.
var oracleCurrentDateStep = exprStep(isCurrentDate, func(e ast.Expression) (ast.Expression, error) {
	if !isCurrentDate(e) {
		return e, nil
	}
	return &ast.FunctionCall{Name: "TRUNC", Arguments: []ast.Expression{e}}, nil
})
