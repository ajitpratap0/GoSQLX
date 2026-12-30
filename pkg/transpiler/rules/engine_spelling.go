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
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// bareDateTimeStep writes CURRENT_DATE(), CURRENT_TIME(), CURRENT_TIMESTAMP(),
// LOCALTIME() and LOCALTIMESTAMP() without the empty parentheses for targets
// whose grammar rejects them: PostgreSQL, SQLite, Oracle and SQL Server read
// these names as keywords, not functions (#1149). MySQL, MariaDB, Snowflake
// and ClickHouse accept both spellings.
func bareDateTimeStep(to keywords.SQLDialect) (step, bool) {
	names := []string{"CURRENT_TIME", "CURRENT_TIMESTAMP", "LOCALTIME", "LOCALTIMESTAMP"}
	switch to {
	case keywords.DialectPostgreSQL, keywords.DialectSQLite:
		names = append(names, "CURRENT_DATE")
	case keywords.DialectOracle, keywords.DialectSQLServer:
		// oracleCurrentDateStep and currentDateStep write CURRENT_DATE(): the
		// bare word has a time of day in Oracle and does not exist in SQL
		// Server.
	default:
		return step{}, false
	}
	bare := func(e ast.Expression) *ast.FunctionCall { return plainCall(e, 0, names...) }
	return exprStep(func(n ast.Node) bool {
		f, ok := n.(*ast.FunctionCall)
		return ok && f != nil && f.NameQuote == 0 && bare(f) != nil
	}, func(e ast.Expression) (ast.Expression, error) {
		if f := bare(e); f != nil && f.NameQuote == 0 {
			return identNamed(strings.ToUpper(f.Name)), nil
		}
		return e, nil
	}), true
}

// localTimeStep renames LOCALTIME, LOCALTIME() and LOCALTIME(n), which both
// sides accept with different meanings. In MySQL and MariaDB it is NOW(), a
// date and a time; in PostgreSQL, Snowflake and ClickHouse it is the time of
// day alone, so a copied name silently loses or gains the date. LOCALTIMESTAMP
// and CURRENT_TIME are the names that keep the meaning. Oracle has no
// LOCALTIME, and its LOCALTIMESTAMP is MySQL's value.
func localTimeStep(from, to keywords.SQLDialect) (step, bool) {
	var name string
	switch from {
	case keywords.DialectMySQL, keywords.DialectMariaDB:
		switch to {
		case keywords.DialectPostgreSQL, keywords.DialectSnowflake, keywords.DialectClickHouse, keywords.DialectOracle:
			name = "LOCALTIMESTAMP"
		}
	case keywords.DialectPostgreSQL, keywords.DialectSnowflake, keywords.DialectClickHouse:
		if to == keywords.DialectMySQL || to == keywords.DialectMariaDB {
			name = "CURRENT_TIME"
		}
	}
	if name == "" {
		return step{}, false
	}
	return exprStep(isLocalTime, func(e ast.Expression) (ast.Expression, error) {
		if !isLocalTime(e) {
			return e, nil
		}
		if f, ok := e.(*ast.FunctionCall); ok {
			return &ast.FunctionCall{Name: name, Arguments: f.Arguments, Pos: f.Pos}, nil
		}
		return identNamed(name), nil
	}), true
}

// isLocalTime reports whether n is the keyword LOCALTIME, bare or called with
// at most a precision. A quoted or qualified name is a column or a user's
// function.
func isLocalTime(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.Identifier:
		return x != nil && x.Table == "" && !x.Quoted && x.Quotes == 0 && x.QuoteStyle == 0 &&
			strings.EqualFold(x.Name, "LOCALTIME")
	case *ast.FunctionCall:
		return x != nil && x.NameQuote == 0 &&
			(plainCall(x, 0, "LOCALTIME") != nil || plainCall(x, 1, "LOCALTIME") != nil)
	}
	return false
}

// intervalUnits maps an interval unit in any spelling the sources use to its
// singular name and, for QUARTER, which PostgreSQL's interval input does not
// read, the equal number of months.
var intervalUnits = map[string]struct {
	unit  string
	scale int64
}{
	"SECOND": {"SECOND", 1}, "SECONDS": {"SECOND", 1}, "SEC": {"SECOND", 1}, "SECS": {"SECOND", 1},
	"MINUTE": {"MINUTE", 1}, "MINUTES": {"MINUTE", 1}, "MIN": {"MINUTE", 1}, "MINS": {"MINUTE", 1},
	"HOUR": {"HOUR", 1}, "HOURS": {"HOUR", 1},
	"DAY": {"DAY", 1}, "DAYS": {"DAY", 1},
	"WEEK": {"WEEK", 1}, "WEEKS": {"WEEK", 1},
	"MONTH": {"MONTH", 1}, "MONTHS": {"MONTH", 1}, "MON": {"MONTH", 1}, "MONS": {"MONTH", 1},
	"QUARTER": {"MONTH", 3},
	"YEAR":    {"YEAR", 1}, "YEARS": {"YEAR", 1},
}

// parseInterval returns the whole number and unit of an interval written with
// one unit: INTERVAL 30 DAY, INTERVAL -1 HOUR, INTERVAL '30 days' or
// INTERVAL '30' DAY. ok is false for every other interval (an expression, a
// fraction, several units), which has no spelling shared by the engines.
func parseInterval(iv *ast.IntervalExpression) (n int64, unit string, ok bool) {
	var num, word string
	switch v := iv.ValueExpr.(type) {
	case nil:
		num, word = strings.TrimSpace(iv.Value), iv.Qualifier
		if word == "" {
			f := strings.Fields(iv.Value)
			if len(f) != 2 {
				return 0, "", false
			}
			num, word = f[0], f[1]
		}
	case *ast.LiteralValue:
		if v == nil {
			return 0, "", false
		}
		s, isText := v.Value.(string)
		if !isText {
			return 0, "", false
		}
		num, word = strings.TrimSpace(s), iv.Unit
	case *ast.UnaryExpression:
		if v == nil || v.Operator != ast.Minus {
			return 0, "", false
		}
		l, isLit := v.Expr.(*ast.LiteralValue)
		if !isLit || l == nil {
			return 0, "", false
		}
		s, isText := l.Value.(string)
		if !isText || strings.HasPrefix(s, "-") {
			return 0, "", false
		}
		num, word = "-"+s, iv.Unit
	default:
		return 0, "", false
	}
	u, known := intervalUnits[strings.ToUpper(word)]
	if !known {
		return 0, "", false
	}
	n, err := strconv.ParseInt(num, 10, 64)
	if err != nil || n > math.MaxInt64/u.scale || n < math.MinInt64/u.scale {
		return 0, "", false
	}
	return n * u.scale, u.unit, true
}

// quotesInterval and numbersInterval name the two spellings of a one-unit
// interval: PostgreSQL and Snowflake read INTERVAL '30 DAY' and reject
// INTERVAL 30 DAY; MySQL, MariaDB and ClickHouse read INTERVAL 30 DAY and
// MySQL and MariaDB reject INTERVAL '30 DAY'.
func quotesInterval(to keywords.SQLDialect) bool {
	return to == keywords.DialectPostgreSQL || to == keywords.DialectSnowflake
}

func numbersInterval(to keywords.SQLDialect) bool {
	return to == keywords.DialectMySQL || to == keywords.DialectMariaDB || to == keywords.DialectClickHouse
}

// intervalSpellingStep writes a one-unit interval in the target's spelling
// (#1149). Intervals it leaves alone are checked by the hazard walk.
func intervalSpellingStep(from, to keywords.SQLDialect) (step, bool) {
	if from == to || !quotesInterval(to) && !numbersInterval(to) {
		return step{}, false
	}
	wants := func(iv *ast.IntervalExpression) bool {
		if iv == nil {
			return false
		}
		if quotesInterval(to) {
			return iv.ValueExpr != nil
		}
		return iv.ValueExpr == nil && iv.Qualifier == ""
	}
	return exprStep(func(n ast.Node) bool {
		iv, ok := n.(*ast.IntervalExpression)
		return ok && wants(iv)
	}, func(e ast.Expression) (ast.Expression, error) {
		iv, ok := e.(*ast.IntervalExpression)
		if !ok || !wants(iv) {
			return e, nil
		}
		n, unit, ok := parseInterval(iv)
		if !ok {
			return e, nil
		}
		num := strconv.FormatInt(n, 10)
		if quotesInterval(to) {
			return &ast.IntervalExpression{Value: num + " " + unit}, nil
		}
		return &ast.IntervalExpression{Value: num + " " + unit, Unit: unit,
			ValueExpr: &ast.LiteralValue{Value: num, Type: "int"}}, nil
	}), true
}

// stringDateStep casts the string of 'date' + INTERVAL and 'date' - INTERVAL
// for PostgreSQL, which reads an untyped string beside an interval as another
// interval and fails (#1149). MySQL and MariaDB read it as a date, or as a date
// and time when it or the interval has a time part, and so does the cast. A
// string that is not written as a date is refused.
func stringDateStep(from keywords.SQLDialect) step {
	operands := func(e ast.Node) (b *ast.BinaryExpression, text string, iv *ast.IntervalExpression) {
		b, ok := e.(*ast.BinaryExpression)
		if !ok || b == nil || b.Operator != "+" && b.Operator != "-" || b.CustomOp != nil {
			return nil, "", nil
		}
		str, other := b.Left, b.Right
		if _, isText := stringLiteral(str); !isText && b.Operator == "+" {
			str, other = other, str
		}
		text, isText := stringLiteral(str)
		iv, isInterval := other.(*ast.IntervalExpression)
		if !isText || !isInterval || iv == nil {
			return nil, "", nil
		}
		return b, text, iv
	}
	return exprStep(func(n ast.Node) bool { b, _, _ := operands(n); return b != nil },
		func(e ast.Expression) (ast.Expression, error) {
			b, text, iv := operands(e)
			if b == nil {
				return e, nil
			}
			n, unit, ok := parseInterval(iv)
			if !ok {
				return e, nil // refused by the hazard walk
			}
			day := isDateText(text, "2006-01-02")
			if !day && !isDateText(text, "2006-01-02 15:04:05") && !isDateText(text, "2006-01-02T15:04:05") {
				return nil, fmt.Errorf("%s: %s reads the string as a date, PostgreSQL as an interval; write it as DATE 'YYYY-MM-DD' or TIMESTAMP 'YYYY-MM-DD hh:mm:ss'",
					exprSQL(b), from)
			}
			wholeDays := unit != "HOUR" && unit != "MINUTE" && unit != "SECOND"
			typ := "TIMESTAMP"
			if day {
				typ = "DATE"
			}
			out := &ast.BinaryExpression{
				Left:     &ast.CastExpression{Expr: &ast.LiteralValue{Value: text, Type: "string"}, Type: typ},
				Operator: b.Operator,
				Right:    &ast.IntervalExpression{Value: strconv.FormatInt(n, 10) + " " + unit},
				Pos:      b.Pos,
			}
			if day && wholeDays {
				// DATE - INTERVAL is a timestamp in PostgreSQL.
				return &ast.CastExpression{Expr: out, Type: "DATE"}, nil
			}
			return out, nil
		})
}

// stringLiteral returns the text of a plain string literal.
func stringLiteral(e ast.Expression) (string, bool) {
	l, ok := e.(*ast.LiteralValue)
	if !ok || l == nil || !strings.EqualFold(l.Type, "string") {
		return "", false
	}
	s, ok := l.Value.(string)
	return s, ok
}

// isDateText reports whether s is a real date in the given layout.
func isDateText(s, layout string) bool {
	_, err := time.Parse(layout, s)
	return err == nil
}

// substringStep writes SUBSTRING(s FROM n [FOR m]) as SUBSTR(s, n [, m]) for
// SQLite, which has no keyword form (#1149). Only a literal start of 1 or
// more and a literal length are rewritten: SQLite counts a zero or negative
// start from the end of the string.
func substringStep() step {
	args := func(e ast.Node) []ast.Expression {
		f, ok := e.(*ast.FunctionCall)
		if !ok || f == nil || len(f.Arguments) < 2 || len(f.Arguments) > 3 ||
			plainCall(f, len(f.Arguments), "SUBSTRING") == nil {
			return nil
		}
		out := []ast.Expression{f.Arguments[0]}
		for i, want := range []string{"FROM", "FOR"}[:len(f.Arguments)-1] {
			k, isKey := f.Arguments[i+1].(*ast.KeywordArgument)
			if !isKey || k == nil || k.Keyword != want {
				return nil
			}
			l, isLit := k.Value.(*ast.LiteralValue)
			if !isLit || l == nil {
				return nil
			}
			s, _ := l.Value.(string)
			if n, err := strconv.Atoi(s); err != nil || n < 0 || want == "FROM" && n < 1 {
				return nil
			}
			out = append(out, l)
		}
		return out
	}
	return exprStep(func(n ast.Node) bool { return args(n) != nil },
		func(e ast.Expression) (ast.Expression, error) {
			if a := args(e); a != nil {
				return &ast.FunctionCall{Name: "SUBSTR", Arguments: a}, nil
			}
			return e, nil
		})
}

// mysqlTrimStep writes TRIM([direction] [remstr] FROM s) for SQLite.
// MySQL and MariaDB trim repeated substrings. SQLite trims a character set.
// They agree for the default space or one literal character. Leave other
// keyword forms for the existing SQLite syntax refusal (#1149).
func mysqlTrimStep() step {
	return exprStep(func(n ast.Node) bool {
		f, ok := n.(*ast.FunctionCall)
		return ok && f != nil && strings.EqualFold(f.Name, "TRIM")
	}, func(e ast.Expression) (ast.Expression, error) {
		f := plainCall(e, 2, "TRIM")
		if f == nil || f.NameQuote != 0 || f.Extras != nil {
			return e, nil
		}
		from, ok := f.Arguments[1].(*ast.KeywordArgument)
		if !ok || from == nil || from.Keyword != "FROM" || !sqliteTrimInput(from.Value) {
			return e, nil
		}
		name, rem := "TRIM", f.Arguments[0]
		if rem == nil {
			return e, nil
		}
		if dir, ok := rem.(*ast.KeywordArgument); ok {
			if dir == nil {
				return e, nil
			}
			switch dir.Keyword {
			case "BOTH":
			case "LEADING":
				name = "LTRIM"
			case "TRAILING":
				name = "RTRIM"
			default:
				return e, nil
			}
			rem = dir.Value
		}
		args := []ast.Expression{from.Value}
		if rem != nil {
			if !sqliteTrimChar(rem) {
				return e, nil
			}
			args = append(args, rem)
		}
		return &ast.FunctionCall{Name: name, Arguments: args, Pos: f.Pos}, nil
	})
}

func sqliteTrimChar(e ast.Expression) bool {
	lit, ok := e.(*ast.LiteralValue)
	if !ok || lit == nil || lit.DialectExtras().Prefix != "" {
		return false
	}
	s, ok := stringLiteral(lit)
	return ok && utf8.ValidString(s) && utf8.RuneCountInString(s) == 1 && s != "\x00"
}

// sqliteTrimInput accepts only values the statement itself shows to be text.
// MySQL and MariaDB keep a trimmed BLOB binary, SQLite returns text, and text
// never equals a BLOB there. A column or a bind parameter may hold either, so
// it needs an explicit CAST(value AS CHAR).
// Do not coerce numbers, binary literals or arbitrary expressions to text:
// MySQL trims 0x78 as "x", whereas SQLite trims "120". Nested calls have
// already been rewritten from the inside out, so check their inputs too.
func sqliteTrimInput(e ast.Expression) bool {
	switch x := unparen(e).(type) {
	case *ast.CastExpression:
		return sqliteTextCast(x)
	case *ast.LiteralValue:
		if x == nil || x.DialectExtras().Prefix != "" {
			return false
		}
		if x.Type == "null" {
			return true
		}
		s, ok := stringLiteral(x)
		return ok && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
	case *ast.FunctionCall:
		if x == nil || x.NameQuote != 0 || x.Extras != nil {
			return false
		}
		n := len(x.Arguments)
		return (n == 1 || n == 2 && sqliteTrimChar(x.Arguments[1])) &&
			plainCall(x, n, "TRIM", "LTRIM", "RTRIM") != nil && sqliteTrimInput(x.Arguments[0])
	}
	return false
}

// sqliteTextCast reports CAST(value AS CHAR) of a column, a bind parameter or
// a text literal. SQLite reads CHAR as text. It ignores the length in CHAR(n),
// and it converts numeric and binary literals differently.
func sqliteTextCast(c *ast.CastExpression) bool {
	if c == nil || c.Try || c.Safe || c.Format != nil || !strings.EqualFold(c.Type, "CHAR") {
		return false
	}
	switch x := unparen(c.Expr).(type) {
	case *ast.Identifier:
		return x != nil && x.Name != "" && x.Name != "*"
	case *ast.LiteralValue:
		return x != nil && x.DialectExtras().Prefix == "" && x.Type == "placeholder" && x.Value == "?" ||
			sqliteTrimInput(x)
	}
	return false
}

// isNullStep writes ISNULL(x), the one-argument test of MySQL, MariaDB and
// ClickHouse, as x IS NULL for SQLite, where ISNULL is a postfix operator and
// the call a syntax error (#1149). Both give 1 or 0.
func isNullStep() step {
	return exprStep(func(n ast.Node) bool {
		f, ok := n.(*ast.FunctionCall)
		return ok && f != nil && f.NameQuote == 0 && plainCall(f, 1, "ISNULL") != nil
	}, func(e ast.Expression) (ast.Expression, error) {
		if f := plainCall(e, 1, "ISNULL"); f != nil && f.NameQuote == 0 {
			return &ast.BinaryExpression{Left: IsNullOperand(f.Arguments[0]), Operator: "IS NULL",
				Right: &ast.LiteralValue{Type: "null"}}, nil
		}
		return e, nil
	})
}

// jsonAggStep writes MySQL's and MariaDB's JSON_OBJECTAGG(k, v) and
// JSON_ARRAYAGG(x) as PostgreSQL's aggregates of the same meaning (#1149).
// PostgreSQL's own JSON_OBJECTAGG takes k : v, not k, v, and its JSON_ARRAYAGG
// leaves null elements out, which MySQL's keeps. MySQL keeps the last value of
// a repeated key, as jsonb_object_agg does; MariaDB keeps every pair in row
// order, as json_object_agg does (compared on the engines). MariaDB's
// DISTINCT and ORDER BY inside JSON_ARRAYAGG mean the same in json_agg; MySQL
// has neither, so such a call is not its aggregate and is left alone.
func jsonAggStep(from keywords.SQLDialect) step {
	object, array := "JSONB_OBJECT_AGG", "JSONB_AGG"
	if from == keywords.DialectMariaDB {
		object, array = "JSON_OBJECT_AGG", "JSON_AGG"
	}
	target := func(e ast.Node) string {
		f, ok := e.(*ast.FunctionCall)
		if !ok || f == nil || f.NameQuote != 0 {
			return ""
		}
		plain := !f.Distinct && len(f.OrderBy) == 0
		switch {
		case strings.EqualFold(f.Name, "JSON_OBJECTAGG") && len(f.Arguments) == 2 && plain:
			return object
		case strings.EqualFold(f.Name, "JSON_ARRAYAGG") && len(f.Arguments) == 1 && (plain || from == keywords.DialectMariaDB):
			return array
		}
		return ""
	}
	return exprStep(func(n ast.Node) bool { return target(n) != "" },
		func(e ast.Expression) (ast.Expression, error) {
			if f, ok := e.(*ast.FunctionCall); ok && target(f) != "" {
				f.Name = target(f)
			}
			return e, nil
		})
}

// IsNullOperand returns e as the operand of an IS NULL test, parenthesized
// when IS would otherwise bind to only part of it. Every target binds IS
// tighter than NOT, AND, OR and XOR, and MySQL and MariaDB bind it tighter
// than BETWEEN, so ISNULL(a OR b) written as a OR b IS NULL tests b alone
// (MySQL 8.4 and MariaDB 11: NOT NULL IS NULL is 0, (NOT NULL) IS NULL is 1).
// Arithmetic and concatenation bind tighter than IS everywhere and are left
// bare; every other operator and predicate is wrapped.
func IsNullOperand(e ast.Expression) ast.Expression {
	switch k := e.(type) {
	case *ast.BinaryExpression:
		if k == nil {
			return e
		}
		if !k.Not && k.CustomOp == nil && !k.PipesOr && !k.Lambda {
			switch k.Operator {
			case "+", "-", "*", "/", "%", "||":
				return e
			}
		}
	case *ast.UnaryExpression:
		if k == nil || k.Operator != ast.Not && k.Operator != ast.BangNot {
			return e
		}
	case *ast.BetweenExpression, *ast.InExpression, *ast.IsPredicateExpression,
		*ast.AnyAllExpression, *ast.AnyExpression, *ast.AllExpression,
		*ast.ExistsExpression, *ast.TernaryExpression, *ast.AssignmentExpression:
	default:
		return e
	}
	return &ast.ParenthesizedExpression{Expr: e}
}
