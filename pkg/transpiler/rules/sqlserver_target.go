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
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func intLit(n int) *ast.LiteralValue {
	return &ast.LiteralValue{Value: strconv.Itoa(n), Type: "int"}
}

func strLit(s string) *ast.LiteralValue {
	return &ast.LiteralValue{Value: s, Type: "string"}
}

func identNamed(name string) *ast.Identifier { return &ast.Identifier{Name: name} }

// boolLiteral reports whether e is a TRUE or FALSE literal and its value.
func boolLiteral(e ast.Expression) (value, ok bool) {
	lit, isLit := e.(*ast.LiteralValue)
	if !isLit || lit == nil || !(strings.EqualFold(lit.Type, "bool") || strings.EqualFold(lit.Type, "boolean")) {
		return false, false
	}
	switch v := lit.Value.(type) {
	case bool:
		return v, true
	default:
		s := fmt.Sprint(v)
		switch {
		case strings.EqualFold(s, "true"):
			return true, true
		case strings.EqualFold(s, "false"):
			return false, true
		}
	}
	return false, false
}

// BoolLiteralsToInt rewrites TRUE and FALSE for targets without a boolean
// literal (SQL Server, Oracle before 23ai). In a value position they become
// 1 and 0. Where the literal is itself a condition (WHERE TRUE, a TRUE
// operand of AND/OR/NOT, a CASE WHEN condition, a JOIN ... ON condition) they
// become 1 = 1 and 1 = 0, because these targets do not accept a bare 1 as a
// predicate. x IS [NOT] TRUE has no equivalent that treats NULL the same way
// and returns an error.
//
// PostgreSQL: SELECT TRUE FROM t WHERE flag = TRUE AND FALSE
// SQL Server: SELECT 1 FROM t WHERE flag = 1 AND 1 = 0
func BoolLiteralsToInt(target keywords.SQLDialect) func(ast.Statement) error {
	return boolStep(target).rule
}

func isBoolLiteral(n ast.Node) bool {
	e, ok := n.(ast.Expression)
	if !ok {
		return false
	}
	_, isBool := boolLiteral(e)
	return isBool
}

func boolStep(target keywords.SQLDialect) step {
	return step{pred: isBoolLiteral, apply: func(stmt ast.Statement) error {
		var perr error
		ast.Inspect(stmt, func(n ast.Node) bool {
			if perr != nil {
				return false
			}
			perr = predicateBools(n, target)
			return perr == nil
		})
		if perr != nil {
			return perr
		}
		return rewriteExprs(stmt, func(e ast.Expression) (ast.Expression, error) {
			if v, ok := boolLiteral(e); ok {
				if v {
					return intLit(1), nil
				}
				return intLit(0), nil
			}
			return e, nil
		})
	}}
}

// asPredicate spells a boolean literal used as a condition.
func asPredicate(e ast.Expression) ast.Expression {
	v, ok := boolLiteral(e)
	if !ok {
		return e
	}
	right := 0
	if v {
		right = 1
	}
	return &ast.BinaryExpression{Left: intLit(1), Operator: "=", Right: intLit(right)}
}

// predicateBools converts boolean literals that sit in a condition position
// of n.
func predicateBools(n ast.Node, target keywords.SQLDialect) error {
	switch x := n.(type) {
	case *ast.SelectStatement:
		x.Where = asPredicate(x.Where)
		x.Having = asPredicate(x.Having)
		for i := range x.Joins {
			x.Joins[i].Condition = asPredicate(x.Joins[i].Condition)
		}
	case *ast.UpdateStatement:
		x.Where = asPredicate(x.Where)
	case *ast.DeleteStatement:
		x.Where = asPredicate(x.Where)
	case *ast.CaseExpression:
		if x.Value == nil {
			for i := range x.WhenClauses {
				x.WhenClauses[i].Condition = asPredicate(x.WhenClauses[i].Condition)
			}
		}
	case *ast.UnaryExpression:
		if x.Operator == ast.Not {
			x.Expr = asPredicate(x.Expr)
		}
	case *ast.BinaryExpression:
		op := strings.ToUpper(x.Operator)
		switch op {
		case "AND", "OR":
			x.Left = asPredicate(x.Left)
			x.Right = asPredicate(x.Right)
		case "IS", "IS NOT":
			if _, ok := boolLiteral(x.Right); ok {
				return fmt.Errorf("IS [NOT] TRUE/FALSE cannot be transpiled to %s", target)
			}
		}
	}
	return nil
}

var sqlServerTypedLiteral = map[string]string{
	"DATE":      "DATE",
	"TIME":      "TIME",
	"DATETIME":  "DATETIME2",
	"TIMESTAMP": "DATETIME2",
}

// TypedLiteralsToCastSQLServer rewrites ANSI typed literals (DATE '2024-01-01',
// TIMESTAMP '2024-01-01 00:00:00') to CAST('...' AS type) for SQL Server, which
// has no typed-literal syntax. TIMESTAMP maps to DATETIME2: in SQL Server
// TIMESTAMP is the row-version type, not a date-time.
//
// PostgreSQL: SELECT DATE '2024-01-01'
// SQL Server: SELECT CAST('2024-01-01' AS DATE)
func TypedLiteralsToCastSQLServer(stmt ast.Statement) error { return typedCastStep.rule(stmt) }

var typedCastStep = exprStep(isTypedLiteral, func(e ast.Expression) (ast.Expression, error) {
	tl, ok := e.(*ast.TypedLiteral)
	if !ok || tl == nil {
		return e, nil
	}
	target, known := sqlServerTypedLiteral[strings.ToUpper(tl.TypeName)]
	if !known {
		return e, nil
	}
	return &ast.CastExpression{Expr: strLit(tl.Value), Type: target}, nil
})

var sqliteTypedLiteral = map[string]string{
	"DATE":      "DATE",
	"TIME":      "TIME",
	"DATETIME":  "DATETIME",
	"TIMESTAMP": "DATETIME",
}

// TypedLiteralsToFunctionSQLite rewrites ANSI typed literals to SQLite's
// date(), time() and datetime() functions. CAST('2024-01-01' AS DATE) would
// give the number 2024 in SQLite (NUMERIC affinity), so the functions, which
// return the ISO text SQLite stores dates as, are the faithful spelling.
//
// PostgreSQL: SELECT DATE '2024-01-01'
// SQLite:     SELECT DATE('2024-01-01')
func TypedLiteralsToFunctionSQLite(stmt ast.Statement) error { return typedFuncStep.rule(stmt) }

var typedFuncStep = exprStep(isTypedLiteral, func(e ast.Expression) (ast.Expression, error) {
	tl, ok := e.(*ast.TypedLiteral)
	if !ok || tl == nil {
		return e, nil
	}
	name, known := sqliteTypedLiteral[strings.ToUpper(tl.TypeName)]
	if !known {
		return e, nil
	}
	if !sqliteLiteralExact(name, tl.Value) {
		return nil, typeError(tl.TypeName+" '"+tl.Value+"'", keywords.DialectSQLite,
			"SQLite's date functions drop fractional seconds, convert offsets to UTC and read only ISO 8601 text",
			"write an ISO 8601 value with whole seconds and no time zone")
	}
	return &ast.FunctionCall{Name: name, Arguments: []ast.Expression{strLit(tl.Value)}}, nil
})

func isTypedLiteral(n ast.Node) bool {
	tl, ok := n.(*ast.TypedLiteral)
	return ok && tl != nil
}

// sqlServerDatePart maps EXTRACT fields with an exact DATEPART equivalent.
// SECOND, EPOCH, DOW and the ISO fields differ (fractional seconds, week-day
// numbering that depends on DATEFIRST) and are refused.
var sqlServerDatePart = map[string]string{
	"YEAR": "year", "QUARTER": "quarter", "MONTH": "month", "WEEK": "iso_week",
	"DAY": "day", "HOUR": "hour", "MINUTE": "minute", "DOY": "dayofyear",
	"DAYOFYEAR": "dayofyear",
}

// SQLServerExtractAndSubstring rewrites the ANSI forms EXTRACT(field FROM x)
// and SUBSTRING(s FROM a [FOR n]) to SQL Server's DATEPART(field, x) and
// SUBSTRING(s, a, n). SQL Server's SUBSTRING requires a length, so an omitted
// FOR becomes 2147483647 (the maximum), which keeps trailing characters.
//
// PostgreSQL: SELECT EXTRACT(YEAR FROM d), SUBSTRING(s FROM 2 FOR 3)
// SQL Server: SELECT DATEPART(year, d), SUBSTRING(s, 2, 3)
func SQLServerExtractAndSubstring(stmt ast.Statement) error { return extractStep.rule(stmt) }

var extractStep = exprStep(func(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.ExtractExpression, *ast.SubstringExpression:
		return true
	case *ast.FunctionCall:
		return x != nil && strings.EqualFold(x.Name, "SUBSTRING")
	}
	return false
}, func(e ast.Expression) (ast.Expression, error) {
	switch x := e.(type) {
	case *ast.ExtractExpression:
		part, ok := sqlServerDatePart[strings.ToUpper(x.Field)]
		if !ok {
			return nil, fmt.Errorf("EXTRACT(%s FROM ...) cannot be transpiled to SQL Server", x.Field)
		}
		return &ast.FunctionCall{Name: "DATEPART", Arguments: []ast.Expression{identNamed(part), x.Source}}, nil
	case *ast.SubstringExpression:
		length := x.Length
		if length == nil {
			length = intLit(2147483647)
		}
		return &ast.FunctionCall{Name: "SUBSTRING", Arguments: []ast.Expression{x.Str, x.Start, length}}, nil
	case *ast.FunctionCall:
		if args, ok := substringArgs(x); ok {
			x.Arguments = args
		}
	}
	return e, nil
})

// substringArgs returns SQL Server's three-argument form of a SUBSTRING call
// written SUBSTRING(s FROM a [FOR n]), SUBSTRING(s FOR n) or SUBSTRING(s, a),
// and false when the call is already SUBSTRING(s, a, n) or has another shape.
func substringArgs(f *ast.FunctionCall) ([]ast.Expression, bool) {
	if !strings.EqualFold(f.Name, "SUBSTRING") || f.Over != nil || len(f.Arguments) < 2 || len(f.Arguments) > 3 {
		return nil, false
	}
	str := f.Arguments[0]
	if _, kw := str.(*ast.KeywordArgument); kw {
		return nil, false
	}
	var start, length ast.Expression
	for i, a := range f.Arguments[1:] {
		k, isKw := a.(*ast.KeywordArgument)
		if !isKw {
			// SUBSTRING(s, a): the comma form lacks a length.
			if i == 0 && len(f.Arguments) == 2 {
				return []ast.Expression{str, a, intLit(2147483647)}, true
			}
			return nil, false
		}
		if k.Value == nil || k.TypeName != "" {
			return nil, false
		}
		switch {
		case k.Keyword == "FROM" && start == nil && length == nil:
			start = k.Value
		case k.Keyword == "FOR" && length == nil:
			length = k.Value
		default:
			return nil, false
		}
	}
	if start == nil {
		start = intLit(1)
	}
	if length == nil {
		length = intLit(2147483647)
	}
	return []ast.Expression{str, start, length}, true
}

// CurrentDateToSQLServer spells CURRENT_DATE, which SQL Server lacks, as
// CAST(GETDATE() AS DATE).
func CurrentDateToSQLServer(stmt ast.Statement) error { return currentDateStep.rule(stmt) }

var currentDateStep = exprStep(isCurrentDate, func(e ast.Expression) (ast.Expression, error) {
	if !isCurrentDate(e) {
		return e, nil
	}
	return &ast.CastExpression{
		Expr: &ast.FunctionCall{Name: "GETDATE"},
		Type: "DATE",
	}, nil
})

// isCurrentDate reports whether n is CURRENT_DATE, or CURRENT_DATE() as MySQL,
// MariaDB, Snowflake and ClickHouse also write it.
func isCurrentDate(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.Identifier:
		return x != nil && x.Table == "" && !x.Quoted && x.QuoteStyle == 0 && strings.EqualFold(x.Name, "CURRENT_DATE")
	case *ast.FunctionCall:
		return x != nil && x.NameQuote == 0 && plainCall(x, 0, "CURRENT_DATE") != nil
	}
	return false
}

// sqlServerIntervalUnit maps INTERVAL units that DATEADD accepts.
var sqlServerIntervalUnit = map[string]string{
	"YEAR": "year", "QUARTER": "quarter", "MONTH": "month", "WEEK": "week",
	"DAY": "day", "HOUR": "hour", "MINUTE": "minute", "SECOND": "second",
}

// IntervalArithmeticToDateAdd rewrites date +/- INTERVAL arithmetic to SQL
// Server's DATEADD(unit, n, date). Only a single-unit whole-number interval has
// that form; a compound or fractional interval, an interval in any other
// position, or an unsupported unit returns an error rather than reaching SQL
// Server, which has no INTERVAL type.
//
// MySQL's DATE_ADD(d, INTERVAL n unit) and DATE_SUB are rewritten the same way.
//
// PostgreSQL: SELECT d + INTERVAL '1 day', d - INTERVAL '2 months'
// SQL Server: SELECT DATEADD(day, 1, d), DATEADD(month, -2, d)
func IntervalArithmeticToDateAdd(stmt ast.Statement) error { return intervalStep.rule(stmt) }

var intervalStep = step{pred: isInterval, apply: intervalToDateAdd}

func intervalToDateAdd(stmt ast.Statement) error {
	if err := rewriteExprs(stmt, func(e ast.Expression) (ast.Expression, error) {
		if f, ok := e.(*ast.FunctionCall); ok && f != nil && len(f.Arguments) == 2 && f.Over == nil {
			// DATE_ADD(d, INTERVAL n unit) and DATE_SUB(d, INTERVAL n unit).
			negate := strings.EqualFold(f.Name, "DATE_SUB") || strings.EqualFold(f.Name, "SUBDATE")
			if iv, isIv := f.Arguments[1].(*ast.IntervalExpression); isIv && iv != nil && f.NameQuote == 0 &&
				(negate || strings.EqualFold(f.Name, "DATE_ADD") || strings.EqualFold(f.Name, "ADDDATE")) {
				unit, amount, err := intervalParts(iv)
				if err != nil {
					return nil, err
				}
				if negate {
					amount = negateAmount(amount)
				}
				return &ast.FunctionCall{Name: "DATEADD", Arguments: []ast.Expression{identNamed(unit), amount, f.Arguments[0]}}, nil
			}
		}
		bin, ok := e.(*ast.BinaryExpression)
		if !ok || bin == nil || (bin.Operator != "+" && bin.Operator != "-") {
			return e, nil
		}
		var iv *ast.IntervalExpression
		var date ast.Expression
		negate := bin.Operator == "-"
		switch {
		case isInterval(bin.Right):
			iv, date = bin.Right.(*ast.IntervalExpression), bin.Left
		case bin.Operator == "+" && isInterval(bin.Left):
			iv, date = bin.Left.(*ast.IntervalExpression), bin.Right
		default:
			return e, nil
		}
		unit, amount, err := intervalParts(iv)
		if err != nil {
			return nil, err
		}
		if negate {
			amount = negateAmount(amount)
		}
		return &ast.FunctionCall{Name: "DATEADD", Arguments: []ast.Expression{identNamed(unit), amount, date}}, nil
	}); err != nil {
		return err
	}
	if anyExpr(stmt, isInterval) {
		return fmt.Errorf("INTERVAL outside date +/- INTERVAL arithmetic cannot be transpiled to SQL Server")
	}
	return nil
}

func isInterval(n ast.Node) bool {
	iv, ok := n.(*ast.IntervalExpression)
	return ok && iv != nil
}

func intervalParts(iv *ast.IntervalExpression) (string, ast.Expression, error) {
	var amount ast.Expression
	var unitWord string
	switch {
	case iv.ValueExpr != nil && iv.Unit != "":
		amount, unitWord = iv.ValueExpr, iv.Unit
	case iv.Qualifier != "":
		n, err := wholeNumber(strings.TrimSpace(iv.Value))
		if err != nil {
			return "", nil, err
		}
		amount, unitWord = n, iv.Qualifier
	default:
		fields := strings.Fields(iv.Value)
		if len(fields) != 2 {
			return "", nil, fmt.Errorf("INTERVAL '%s' cannot be transpiled to SQL Server: only one unit is supported", iv.Value)
		}
		n, err := wholeNumber(fields[0])
		if err != nil {
			return "", nil, err
		}
		amount, unitWord = n, fields[1]
	}
	word := strings.ToUpper(unitWord)
	unit, ok := sqlServerIntervalUnit[strings.TrimSuffix(word, "S")]
	if !ok {
		return "", nil, fmt.Errorf("INTERVAL unit %s cannot be transpiled to SQL Server", unitWord)
	}
	return unit, amount, nil
}

func wholeNumber(s string) (ast.Expression, error) {
	if _, err := strconv.ParseInt(s, 10, 64); err != nil {
		return nil, fmt.Errorf("INTERVAL amount %q cannot be transpiled to SQL Server: only whole numbers are supported", s)
	}
	return &ast.LiteralValue{Value: s, Type: "int"}, nil
}

func negateAmount(e ast.Expression) ast.Expression {
	if lit, ok := e.(*ast.LiteralValue); ok && lit != nil && lit.Type == "int" {
		if s, isStr := lit.Value.(string); isStr {
			if strings.HasPrefix(s, "-") {
				return &ast.LiteralValue{Value: strings.TrimPrefix(s, "-"), Type: "int"}
			}
			return &ast.LiteralValue{Value: "-" + strings.TrimPrefix(s, "+"), Type: "int"}
		}
	}
	return &ast.BinaryExpression{Left: intLit(0), Operator: "-", Right: &ast.ParenthesizedExpression{Expr: e}}
}

// StartTransactionToBegin spells the ANSI START TRANSACTION as BEGIN
// TRANSACTION for SQL Server and SQLite, which lack START TRANSACTION.
// Modifiers (ISOLATION LEVEL, READ ONLY, ...) have no common spelling and
// return an error.
func StartTransactionToBegin(target keywords.SQLDialect) func(ast.Statement) error {
	return func(stmt ast.Statement) error {
		tx, ok := stmt.(*ast.TransactionStatement)
		if !ok || tx == nil || tx.Action != "START TRANSACTION" {
			return nil
		}
		if text := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(tx.Text), ";")); text != "" &&
			!strings.EqualFold(strings.Join(strings.Fields(text), " "), "START TRANSACTION") {
			return fmt.Errorf("START TRANSACTION modifiers cannot be transpiled to %s", target)
		}
		tx.Action = "BEGIN"
		tx.Text = "BEGIN TRANSACTION"
		return nil
	}
}
