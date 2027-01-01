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

package transpiler

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Functions both engines have under one name with another result: STDDEV and
// VARIANCE, LOG, CONCAT, SUBSTR, LIKE's backslash and TRUNC of a date. They
// are rewritten on the tree as parsed (translateCalls), so every call seen
// here is one the source wrote.

const wordsOfMeaning = wordGreatest | wordLeast | wordRegexp | wordStddev | wordVariance | wordLog | wordConcat |
	wordSubstr | wordTrunc | wordMD5 | wordSHA | wordInstr | wordMid |
	wordLeftCall | wordLeftSpaceCall | wordRightCall | wordRightSpaceCall

// translateSample names the sample standard deviation and variance for a
// target where the short names are the population values, or absent. MySQL and
// MariaDB sources have population values: population_aggregates.go.
func translateSample(f *ast.FunctionCall, name string, from, to keywords.SQLDialect) (ast.Expression, error) {
	if len(f.Arguments) != 1 || mysqlFamily(from) || !mysqlFamily(to) && to != dClickHouse {
		return f, nil
	}
	if f.Distinct && mysqlFamily(to) {
		return nil, &UnsupportedConstructError{Construct: name + "(DISTINCT)", Pos: f.Pos, Target: to,
			Hint: "aggregate the rows of a SELECT DISTINCT subquery"}
	}
	if f.Name = "STDDEV_SAMP"; name == "VARIANCE" {
		f.Name = "VAR_SAMP"
	}
	return f, nil
}

// logForm says what d's LOG computes.
type logForm uint8

const (
	logNone      logForm = iota // no LOG, or not known
	logTen                      // LOG(x) is base 10, LOG(base, x)
	logE                        // LOG(x) is base e, LOG(base, x)
	logELast                    // LOG(x) is base e, LOG(x, base)
	logBaseFirst                // LOG(base, x) only
)

// logOf reads the vendors' manuals:
//
//	https://www.postgresql.org/docs/17/functions-math.html
//	https://docs.aws.amazon.com/redshift/latest/dg/r_LOG.html
//	https://www.sqlite.org/lang_mathfunc.html
//	https://dev.mysql.com/doc/refman/8.4/en/mathematical-functions.html
//	https://learn.microsoft.com/en-us/sql/t-sql/functions/log-transact-sql
//	https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/mathematical_functions
//	https://docs.snowflake.com/en/sql-reference/functions/log
func logOf(d keywords.SQLDialect) logForm {
	switch d {
	case dPostgres, keywords.DialectRedshift, dSQLite:
		return logTen
	case dMySQL, dMariaDB, dClickHouse:
		return logE
	case dSQLServer, dBigQuery:
		return logELast
	case dOracle, dSnowflake:
		return logBaseFirst
	}
	return logNone
}

func translateLog(f *ast.FunctionCall, from, to keywords.SQLDialect) ast.Expression {
	src, dst := logOf(from), logOf(to)
	if src == logNone || dst == logNone {
		return f
	}
	natural := func(l logForm) bool { return l == logE || l == logELast }
	switch args := f.Arguments; len(args) {
	case 1:
		switch {
		case src == logTen && natural(dst):
			f.Name = "LOG10"
		case src == logTen && dst == logBaseFirst:
			f.Arguments = []ast.Expression{intLiteral("10"), args[0]}
		case natural(src) && !natural(dst):
			f.Name = "LN"
		}
	case 2:
		// ClickHouse has no base argument.
		x, base := args[1], args[0]
		if src == logELast {
			x, base = base, x
		}
		switch {
		case from == dClickHouse:
		case to == dClickHouse:
			ln := func(e ast.Expression) ast.Expression {
				return &ast.FunctionCall{Name: "LN", Arguments: []ast.Expression{e}, Pos: f.Pos}
			}
			return paren(&ast.BinaryExpression{Left: ln(x), Operator: "/", Right: ln(base)})
		case (src == logELast) != (dst == logELast):
			f.Arguments = []ast.Expression{args[1], args[0]}
		}
	}
	return f
}

// concatSkips reports whether d's CONCAT reads a NULL argument as an empty
// string; elsewhere the result is NULL.
func concatSkips(d keywords.SQLDialect) (skips, known bool) {
	switch d {
	case dPostgres, dSQLServer, dSQLite, dOracle:
		return true, true
	case dMySQL, dMariaDB, dSnowflake, dBigQuery, dClickHouse, keywords.DialectRedshift:
		return false, true
	}
	return false, false
}

func translateConcat(f *ast.FunctionCall, from, to keywords.SQLDialect) (ast.Expression, error) {
	src, ok1 := concatSkips(from)
	dst, ok2 := concatSkips(to)
	emptyIsNull := from == dOracle || to == dOracle
	sure := true
	for _, a := range f.Arguments {
		sure = sure && neverNull(a, emptyIsNull)
	}
	// translateSource writes SQL Server's + of text as CONCAT, without a
	// position. It returns NULL for a NULL.
	if f.Pos.Line == 0 || !ok1 || !ok2 || src == dst || sure || len(f.Arguments) < 2 {
		return f, nil
	}
	if src {
		for i, a := range f.Arguments {
			if neverNull(a, emptyIsNull) {
				continue
			}
			if to == dSnowflake {
				// COALESCE takes the type of its first argument there.
				a = &ast.CastExpression{Expr: a, Type: "VARCHAR"}
			}
			f.Arguments[i] = &ast.FunctionCall{Name: "COALESCE", Arguments: []ast.Expression{a, stringLiteralOf("")}}
		}
		return f, nil
	}
	if to == dOracle {
		// Its || skips NULL as well.
		return nullIfAnyNull(f, joined(f.Arguments, "||", ""), to)
	}
	if to == dSQLServer {
		return joined(f.Arguments, "+", "NVARCHAR(MAX)"), nil
	}
	return joined(f.Arguments, "||", "TEXT"), nil
}

func stringLiteralOf(s string) ast.Expression { return &ast.LiteralValue{Value: s, Type: "string"} }

// joined writes args with op between them. SQL Server's + adds numbers, so
// every argument that is not text is cast; || needs one text operand among
// the first two, and castTo "" leaves all as written.
func joined(args []ast.Expression, op, castTo string) ast.Expression {
	isText := func(e ast.Expression) bool { l, ok := e.(*ast.LiteralValue); _, text := pathString(l, ok); return text }
	var out ast.Expression
	for i, a := range args {
		switch {
		case isText(a):
		case castTo != "" && (op == "+" || i == 0 && !isText(args[1])):
			a = &ast.CastExpression{Expr: a, Type: castTo}
		default:
			a = operandOf(a)
		}
		if out == nil {
			out = a
			continue
		}
		out = &ast.BinaryExpression{Left: out, Operator: op, Right: a}
	}
	return paren(out)
}

// operandOf wraps e in parentheses unless it binds as one operand.
func operandOf(e ast.Expression) ast.Expression {
	switch e.(type) {
	case *ast.Identifier, *ast.LiteralValue, *ast.FunctionCall, *ast.CastExpression, *ast.ParenthesizedExpression, *ast.CaseExpression:
		return e
	}
	return paren(e)
}

// nullIfAnyNull is NULL when an argument of f is NULL, and value otherwise.
func nullIfAnyNull(f *ast.FunctionCall, value ast.Expression, to keywords.SQLDialect) (ast.Expression, error) {
	refuse := &UnsupportedConstructError{Construct: strings.ToUpper(f.Name) + "() of arguments that may be NULL", Pos: f.Pos, Target: to,
		Hint: "the source returns NULL when an argument is NULL, the target skips it; test the arguments in a CASE"}
	var cond ast.Expression
	for _, a := range f.Arguments {
		if neverNull(a, to == dOracle) {
			continue
		}
		c, ok := cloneExpression(a)
		if !ok || !repeatable(a) || len(f.Arguments) > maxExtremeArgs {
			return nil, refuse
		}
		test := ast.Expression(&ast.BinaryExpression{Left: operandOf(c), Operator: "IS NULL", Right: &ast.LiteralValue{Type: "null"}})
		if cond != nil {
			test = &ast.BinaryExpression{Left: cond, Operator: "OR", Right: test}
		}
		cond = test
	}
	return caseWhen(cond, &ast.LiteralValue{Type: "null"}, value), nil
}

// translateConcatWS refuses CONCAT_WS where one engine skips NULL values and
// the other returns NULL: ClickHouse and Snowflake return NULL.
func translateConcatWS(f *ast.FunctionCall, from, to keywords.SQLDialect) error {
	nulls := func(d keywords.SQLDialect) bool { return d == dClickHouse || d == dSnowflake }
	skips := func(d keywords.SQLDialect) bool {
		return d == dPostgres || d == dSQLServer || d == dSQLite || mysqlFamily(d)
	}
	if !(nulls(from) && skips(to) || skips(from) && nulls(to)) {
		return nil
	}
	for _, a := range f.Arguments[min(1, len(f.Arguments)):] {
		if !neverNull(a, false) {
			hint := "the source returns NULL when a value is NULL, the target skips the value"
			switch to {
			case dClickHouse:
				hint = "write arrayStringConcat([a, b], ','), which skips NULL values as the source does"
			case dSnowflake:
				hint = "write ARRAY_TO_STRING(ARRAY_CONSTRUCT_COMPACT(a, b), ','), which skips NULL values as the source does"
			}
			return &UnsupportedConstructError{Construct: "CONCAT_WS() of values that may be NULL", Pos: f.Pos, Target: to, Hint: hint}
		}
	}
	return nil
}

// startForm says how d's SUBSTR reads a start below 1.
type startForm uint8

const (
	startOther  startForm = iota
	startWindow           // positions before the string count towards the length
	startEmpty            // negative: from the end; 0: an empty string
	startOne              // negative: from the end; 0: the same as 1
	startLite             // negative: from the end; 0: as startWindow
)

func startOf(d keywords.SQLDialect) startForm {
	switch d {
	case dPostgres, keywords.DialectRedshift, dSQLServer:
		return startWindow
	case dMySQL, dMariaDB, dClickHouse:
		return startEmpty
	case dOracle, dSnowflake, dBigQuery:
		return startOne
	case dSQLite:
		return startLite
	}
	return startOther
}

// translateSubstring translates a start below 1. The call is SUBSTR or
// SUBSTRING, with commas or with FROM and FOR. See meaning_substring.go for a
// start that is not a literal.
func translateSubstring(f *ast.FunctionCall, from, to keywords.SQLDialect) (ast.Expression, error) {
	src, dst := startOf(from), startOf(to)
	if src == startOther || dst == startOther || len(f.Arguments) < 2 || len(f.Arguments) > 3 {
		return f, nil
	}
	args := make([]ast.Expression, len(f.Arguments))
	for i, a := range f.Arguments {
		if k, ok := a.(*ast.KeywordArgument); ok {
			if i == 0 || k.Keyword != [...]string{"", "FROM", "FOR"}[i] || k.Value == nil {
				return f, nil
			}
			a = k.Value
		}
		args[i] = a
	}
	inside := atLeast(args[1], 1)
	if len(args) == 3 && !atLeast(args[2], 0) {
		changed, err := translateLength(f, args, from, to)
		if err != nil {
			return nil, err
		}
		if changed {
			f = &ast.FunctionCall{Name: f.Name, Arguments: args, Pos: f.Pos}
		}
	}
	if src == dst && src != startEmpty || inside {
		return f, nil
	}
	start, ok := intValue(args[1])
	if !ok {
		return translateComputedStart(f, args, from, to)
	}
	if start > 0 {
		return f, nil
	}
	refuse := func(hint string) (ast.Expression, error) {
		return nil, &UnsupportedConstructError{Construct: fmt.Sprintf("%s with start %d", strings.ToUpper(f.Name), start), Pos: f.Pos, Target: to, Hint: hint}
	}
	number := func(n int) ast.Expression { return intLiteral(strconv.Itoa(n)) }
	call := func(name string, args ...ast.Expression) ast.Expression {
		return &ast.FunctionCall{Name: name, Arguments: args, Pos: f.Pos}
	}
	switch {
	case src == startWindow || src == startLite && start == 0:
		if dst == startWindow || dst == startLite && start == 0 {
			return f, nil
		}
		args[1] = number(1)
		if len(args) == 3 {
			if n, ok := intValue(args[2]); ok {
				args[2] = number(max(0, n+start-1))
			} else {
				args[2] = &ast.BinaryExpression{Left: operandOf(args[2]), Operator: "-", Right: number(1 - start)}
			}
		}
		return call(f.Name, args...), nil
	case start == 0 && src == startOne:
		args[1] = number(1)
		return call(f.Name, args...), nil
	case start == 0:
		if dst == startEmpty && to != dClickHouse {
			return f, nil
		}
		return refuse("the source returns an empty string for start 0; positions start at 1")
	case dst != startWindow:
		if start == -1 || shortStart(from) == shortStart(to) {
			return f, nil
		}
		return translateComputedStart(f, args, from, to)
	case to == dSQLServer:
		return refuse("use RIGHT() or compute the start from LEN(); the source counts a negative start from the end")
	}
	// From the end, for PostgreSQL and Redshift. A string shorter than the
	// start gives an empty string in MySQL, Oracle and Snowflake, the whole
	// string in BigQuery, and in ClickHouse and SQLite what is left after the
	// positions before the string are counted.
	n := -start
	copyOf := func() ast.Expression {
		if c, ok := cloneExpression(args[0]); ok && repeatable(args[0]) {
			return c
		}
		return nil
	}
	if len(args) == 3 && (from == dSQLite || from == dClickHouse) && n > 1 {
		c := copyOf()
		if c == nil {
			return refuse("compute the start from LENGTH() of a column; the source counts a negative start from the end")
		}
		return call(f.Name, args[0], &ast.BinaryExpression{Left: call("LENGTH", c), Operator: "-", Right: number(n - 1)}, args[2]), nil
	}
	out := call("RIGHT", args[0], number(n))
	if len(args) == 3 {
		out = call(f.Name, out, number(1), args[2])
	}
	if n == 1 || from == dSQLite || from == dClickHouse || from == dBigQuery {
		return out, nil
	}
	c := copyOf()
	if c == nil {
		return refuse("use RIGHT() on a column; the source returns an empty string when the text is shorter")
	}
	short := stringLiteralOf("")
	if from == dOracle {
		short = &ast.LiteralValue{Type: "null"}
	}
	return caseWhen(&ast.BinaryExpression{Left: call("LENGTH", c), Operator: "<", Right: number(n)}, short, out), nil
}

// intValue returns the value of an integer literal with an optional sign.
func intValue(e ast.Expression) (int, bool) {
	sign := 1
	if u, ok := e.(*ast.UnaryExpression); ok && u.Operator == ast.Minus {
		sign, e = -1, u.Expr
	}
	l, ok := e.(*ast.LiteralValue)
	if !ok || strings.EqualFold(l.Type, "string") {
		return 0, false
	}
	n, err := strconv.ParseInt(fmt.Sprint(l.Value), 10, 32)
	return sign * int(n), err == nil
}

// refuseDateTrunc refuses Oracle's and Snowflake's TRUNC(x) for SQLite, whose
// TRUNC of a date is NULL, unless x is a number.
func refuseDateTrunc(f *ast.FunctionCall, from, to keywords.SQLDialect) error {
	if to != dSQLite || from != dOracle && from != dSnowflake || len(f.Arguments) != 1 || numberExpression(f.Arguments[0]) {
		return nil
	}
	return &UnsupportedConstructError{Construct: "TRUNC(x) of a value that may be a date", Pos: f.Pos, Target: to,
		Hint: "write date(x) for a date, or TRUNC(x * 1) for a number; SQLite's TRUNC of a date is NULL"}
}

// numberExpression reports an expression that is a number whatever its columns are.
func numberExpression(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.LiteralValue:
		return x != nil && !strings.EqualFold(x.Type, "string") && x.Type != "placeholder"
	case *ast.ParenthesizedExpression:
		return numberExpression(x.Expr)
	case *ast.UnaryExpression:
		return x.Operator == ast.Minus && numberExpression(x.Expr)
	case *ast.BinaryExpression:
		return x.CustomOp == nil && (x.Operator == "*" || x.Operator == "/" || x.Operator == "%")
	case *ast.FunctionCall:
		switch strings.ToUpper(x.Name) {
		case "ABS", "SQRT", "POWER", "MOD", "LENGTH", "COUNT", "SUM", "AVG", "LN", "LOG", "EXP", "SIGN", "TO_NUMBER":
			return true
		}
	}
	return false
}

// likeEscapes reports whether d's LIKE reads a backslash as the escape
// character when no ESCAPE clause names one.
//
//	https://www.postgresql.org/docs/17/functions-matching.html
//	https://dev.mysql.com/doc/refman/8.4/en/string-comparison-functions.html
//	https://docs.snowflake.com/en/sql-reference/functions/like
//	https://www.sqlite.org/lang_expr.html#like
func likeEscapes(d keywords.SQLDialect) (escapes, known bool) {
	switch d {
	case dPostgres, keywords.DialectRedshift, dMySQL, dMariaDB, dClickHouse, dBigQuery:
		return true, true
	case dSQLite, dOracle, dSQLServer, dSnowflake:
		return false, true
	}
	return false, false
}

// translateLike keeps the meaning of a backslash in a literal LIKE pattern.
func translateLike(b *ast.BinaryExpression, from, to keywords.SQLDialect) {
	if b == nil || b.CustomOp != nil || !strings.EqualFold(b.Operator, "LIKE") && !strings.EqualFold(b.Operator, "ILIKE") ||
		b.DialectExtras().Escape != nil {
		return
	}
	src, ok1 := likeEscapes(from)
	dst, ok2 := likeEscapes(to)
	l, isLiteral := b.Right.(*ast.LiteralValue)
	if !ok1 || !ok2 || src == dst || !isLiteral {
		return
	}
	s, isText := stringValue(l)
	if !isText || !strings.Contains(s, `\`) {
		return
	}
	if src {
		b.EnsureExtras().Escape = stringLiteralOf(`\`)
	} else {
		l.Value = strings.ReplaceAll(s, `\`, `\\`)
	}
}
