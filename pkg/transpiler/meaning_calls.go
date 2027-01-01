// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// This file rewrites the calls that keep their name across dialects but not
// their result: GREATEST / LEAST with a NULL argument, REGEXP_REPLACE, and
// the ones of meaning_functions.go.

// translateDumpCalls records every refusal before the other call rules run.
func translateDumpCalls(stmt ast.Statement, sql string, lines []int, to keywords.SQLDialect) error {
	var found []*UnsupportedConstructError
	_ = rules.RewriteExpressions(stmt, func(e ast.Expression) (ast.Expression, error) {
		out, construct, hint := rules.MySQLDumpExpression(e, to, isCondition, sql, lines)
		if construct == "" {
			return out, nil
		}
		pos := firstLocated([]ast.Expression{e})
		if s, ok := stmt.(*ast.SelectStatement); ok && pos.Line == 0 {
			pos = s.Pos
		}
		found = append(found, &UnsupportedConstructError{Construct: construct, Pos: pos, Target: to, Hint: hint})
		// A refused call must not trigger another target-specific refusal.
		return intLiteral("0"), nil
	})
	return allFound(found)
}

// translateCalls rewrites or refuses those calls in stmt.
func translateCalls(stmt ast.Statement, sql string, from, to keywords.SQLDialect, joinComparisons bool) error {
	var lines []int
	var pending julianDays
	// A column default takes the bare keyword in every target.
	table, plainTable := stmt.(*ast.CreateTableStatement)
	plainTable = plainTable && table.AsQuery == nil
	if _, alter := stmt.(*ast.AlterTableStatement); alter {
		plainTable = true
	}
	joins := nullSafeJoins(stmt, joinComparisons)
	// MySQL and MariaDB read date arithmetic and formats the same way.
	family := mysqlFamily(from) && mysqlFamily(to)
	translate := func(e ast.Expression) (ast.Expression, error) {
		if out, err := sourceOperator(e, from, to, joins); out != nil || err != nil {
			return out, err
		}
		if b, ok := e.(*ast.BinaryExpression); ok {
			if pending != nil && b.Operator == "-" {
				if out, err := pending.difference(b, to); out != nil || err != nil {
					return out, err
				}
			}
			translateLike(b, from, to)
			if family {
				return b, nil
			}
			return translateDateBinary(b, from, to)
		}
		if x, ok := e.(*ast.CastExpression); ok && x.Try && from == dSQLServer && to != dGeneric {
			return serverTryCast(x, to, stmt)
		}
		if x, ok := e.(*ast.ExtractExpression); ok && from != dGeneric && to != dGeneric {
			return translateExtract(x, from, to)
		}
		if from == dSQLite && to != dGeneric && !plainTable && bareDateWord(e, "CURRENT_TIMESTAMP") {
			return utcTimestamp(to), nil
		}
		if id, ok := e.(*ast.Identifier); ok && from == dOracle && to != dGeneric && (bareDateWord(id, "SESSIONTIMEZONE") || bareDateWord(id, "DBTIMEZONE")) {
			return nil, &UnsupportedConstructError{Construct: strings.ToUpper(id.Name), Pos: id.Pos, Target: to, Hint: "read the time zone setting of the target"}
		}
		if from == dOracle && to != dBigQuery && bareDateWord(e, "SYSTIMESTAMP") {
			return currentTimestamp(to), nil
		}
		if in, ok := e.(*ast.InExpression); ok && to == dClickHouse && hasNullLiteral(in.List) {
			return clickHouseMembership(in)
		}
		if q, ok := e.(*ast.SubqueryExpression); ok && to == dClickHouse {
			return translateEmptyCount(q)
		}
		if mysqlFamily(from) && !mysqlFamily(to) && to != dGeneric {
			if name := bareUTCWord(e); name != "" {
				if out := mysqlUTC(name, to); out != nil {
					return out, nil
				}
				return nil, noTimeOfDay(name, to, e)
			}
		}
		f, ok := e.(*ast.FunctionCall)
		if !ok || f == nil || f.NameQuote != 0 {
			return e, nil
		}
		name := strings.ToUpper(f.Name)
		clickDateCall := from == dClickHouse && clickDateFunction(name)
		small := smallFunction(name, from) && to != dGeneric
		if (dateFunction(name) || clickDateCall || small) && quotedDateCall(f, sql, &lines) {
			return f, nil
		}
		if name == "STDDEV" || name == "VARIANCE" {
			return translateSample(f, name, from, to)
		}
		if small {
			return translateSmall(f, name, from, to)
		}
		if f.Over != nil || f.Filter != nil || f.Distinct ||
			len(f.OrderBy) > 0 || len(f.WithinGroup) > 0 || len(f.Parameters) > 0 {
			return e, nil
		}
		if clickDateCall && to != dGeneric {
			return clickDate(f, name, to)
		}
		switch name {
		case "DATEDIFF", "DATEPART", "DATENAME", "ADD_MONTHS":
			return datePartsCall(f, name, from, to)
		case "GREATEST", "LEAST":
			out, err := translateExtreme(f, from, to)
			if g, ok := out.(*ast.FunctionCall); ok && to == dSQLite && from != dSQLite && from != dGeneric && len(g.Arguments) > 0 {
				if len(g.Arguments) == 1 { // MAX of one value is the aggregate
					return paren(g.Arguments[0]), err
				}
				g.Name = "MAX"
				if name == "LEAST" {
					g.Name = "MIN"
				}
			}
			return out, err
		case "REGEXP_REPLACE":
			return translateRegexpReplace(f, from, to)
		case "LOG":
			return translateLog(f, from, to), nil
		case "CONCAT":
			return translateConcat(f, from, to)
		case "CONCAT_WS", "CONCATWITHSEPARATOR":
			return f, translateConcatWS(f, from, to)
		case "SUBSTR", "SUBSTRING":
			return translateSubstring(f, from, to)
		case "MID":
			if !mysqlFamily(from) || mysqlFamily(to) || len(f.Arguments) < 2 {
				return e, nil
			}
			f.Name = "SUBSTRING"
			return translateSubstring(f, from, to)
		case "LEFT", "RIGHT":
			return translateEnds(f, name, from, to)
		case "DATE", "TIME", "DATETIME", "CURRENT_TIMESTAMP", "UNIXEPOCH", "JULIANDAY", "STRFTIME":
			if from == dSQLite && to != dGeneric {
				return pending.translate(f, name, to)
			}
			if name == "CURRENT_TIMESTAMP" && mysqlFamily(from) && to == dClickHouse && len(f.Arguments) == 1 {
				return translateNow(f, to)
			}
		case "TRUNC", "DATE_TRUNC", "TO_CHAR", "DATE_FORMAT":
			if family {
				return f, nil
			}
			return translateDateFormat(f, name, from, to)
		case "DATE_ADD", "DATE_SUB", "ADDDATE", "SUBDATE", "DATEADD", "CURDATE", "CURRENT_DATE", "CURTIME", "GETUTCDATE", "SYSUTCDATETIME", "GETDATE", "NOW":
			if family {
				return f, nil
			}
			return translateDateCall(f, name, from, to)
		case "MD5", "SHA1", "SHA":
			return translateHash(f, name, from, to), nil
		case "HEX", "TO_HEX":
			return translateHashText(f, name, from, to), nil
		case "INSTR":
			return translateInstr(f, from, to)
		case "LENGTH", "CHAR_LENGTH", "CHARACTER_LENGTH", "OCTET_LENGTH", "LENGTHB", "LENGTHUTF8":
			return translateTextLength(f, name, from, to), nil
		}
		return e, nil
	}
	if to != dClickHouse {
		return rewriteCalls(stmt, to, &pending, translate)
	}
	return rewriteCalls(stmt, to, &pending, func(e ast.Expression) (ast.Expression, error) {
		out, err := translate(e)
		clickHouseCharacters(out)
		return out, err
	})
}

// nullSkipping reports how d's GREATEST and LEAST treat a NULL argument. known
// is false for a dialect without the functions or without documented behaviour.
//
// NULL arguments are ignored:
//
//	https://www.postgresql.org/docs/17/functions-conditional.html
//	https://docs.aws.amazon.com/redshift/latest/dg/r_GREATEST_LEAST.html
//	https://learn.microsoft.com/en-us/sql/t-sql/functions/logical-functions-greatest-transact-sql
//	https://clickhouse.com/docs/sql-reference/functions/conditional-functions (24.12 and later)
//
// A NULL argument gives NULL:
//
//	https://dev.mysql.com/doc/refman/8.4/en/comparison-operators.html
//	https://mariadb.com/kb/en/least/
//	https://docs.snowflake.com/en/sql-reference/functions/greatest
//	https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/mathematical_functions
//	https://www.sqlite.org/lang_corefunc.html#max_scalar (MAX and MIN of several values)
//	Oracle (its SQL reference is silent): https://www.postgresql.org/message-id/20070629224135.GA2150%40wolff.to
func nullSkipping(d keywords.SQLDialect) (skips, known bool) {
	switch d {
	case dPostgres, keywords.DialectRedshift, dSQLServer, dClickHouse:
		return true, true
	case dMySQL, dMariaDB, dOracle, dSnowflake, dBigQuery, dSQLite:
		return false, true
	}
	return false, false
}

// maxExtremeArgs bounds the rewritten call, whose size grows with the square
// of the argument count.
const maxExtremeArgs = 8

// translateExtreme keeps a GREATEST / LEAST call whose NULL handling cannot
// show, or writes the source's handling in the target's terms.
func translateExtreme(f *ast.FunctionCall, from, to keywords.SQLDialect) (ast.Expression, error) {
	src, srcKnown := nullSkipping(from)
	dst, dstKnown := nullSkipping(to)
	if !srcKnown || !dstKnown || src == dst || len(f.Arguments) < 2 {
		return f, nil
	}
	// Oracle reads '' as NULL.
	emptyIsNull := from == dOracle || to == dOracle
	var nullable []int
	for i, a := range f.Arguments {
		if !neverNull(a, emptyIsNull) {
			nullable = append(nullable, i)
		}
	}
	if len(nullable) == 0 {
		return f, nil
	}
	refuse := func(why string) (ast.Expression, error) {
		return nil, &UnsupportedConstructError{
			Construct: strings.ToUpper(f.Name) + "() of arguments that may be NULL (" + why + ")", Pos: f.Pos, Target: to,
			Hint: "one engine skips NULL arguments and the other returns NULL; " +
				"write a CASE or COALESCE form over columns that states which you want",
		}
	}
	if len(f.Arguments) > maxExtremeArgs {
		return refuse("more than 8 arguments")
	}
	for _, a := range f.Arguments {
		if !repeatable(a) {
			return refuse("an argument that cannot be repeated")
		}
	}
	copyOf := func(i int) (ast.Expression, error) {
		c, ok := cloneExpression(f.Arguments[i])
		if !ok {
			return nil, &UnsupportedConstructError{Construct: strings.ToUpper(f.Name) + "() argument that cannot be copied", Pos: f.Pos, Target: to}
		}
		return c, nil
	}
	if !src {
		// The source returns NULL for any NULL; the target would skip it.
		var cond ast.Expression
		for _, i := range nullable {
			c, err := copyOf(i)
			if err != nil {
				return nil, err
			}
			test := ast.Expression(&ast.BinaryExpression{Left: rules.IsNullOperand(c), Operator: "IS NULL",
				Right: &ast.LiteralValue{Type: "null"}})
			if cond != nil {
				test = &ast.BinaryExpression{Left: cond, Operator: "OR", Right: test}
			}
			cond = test
		}
		return &ast.CaseExpression{
			WhenClauses: []ast.WhenClause{{Condition: cond, Result: &ast.LiteralValue{Type: "null"}}},
			ElseClause:  f,
		}, nil
	}
	// The source skips NULLs; the target would return NULL. Each argument
	// that may be NULL falls back to the others, in turn.
	args := make([]ast.Expression, len(f.Arguments))
	copy(args, f.Arguments)
	for _, i := range nullable {
		c := &ast.FunctionCall{Name: "COALESCE"}
		for k := range f.Arguments {
			a, err := copyOf((i + k) % len(f.Arguments))
			if err != nil {
				return nil, err
			}
			c.Arguments = append(c.Arguments, a)
		}
		args[i] = c
	}
	return &ast.FunctionCall{Name: f.Name, Arguments: args, Pos: f.Pos}, nil
}

// neverNull reports whether the statement itself shows e is not NULL.
func neverNull(e ast.Expression, emptyIsNull bool) bool {
	switch x := e.(type) {
	case *ast.LiteralValue:
		if x == nil || x.Type == "null" || x.Type == "placeholder" || x.Value == nil {
			return false
		}
		s, isText := stringValue(x)
		return !emptyIsNull || !isText || s != ""
	case *ast.TypedLiteral:
		return x != nil
	case *ast.ParenthesizedExpression:
		return x != nil && neverNull(x.Expr, emptyIsNull)
	case *ast.UnaryExpression:
		return x != nil && (x.Operator == ast.Minus || x.Operator == ast.Plus) && neverNull(x.Expr, emptyIsNull)
	case *ast.FunctionCall:
		if x == nil || x.Over != nil || x.NameQuote != 0 {
			return false
		}
		if strings.EqualFold(x.Name, "COUNT") {
			return true
		}
		if !strings.EqualFold(x.Name, "COALESCE") {
			return false
		}
		for _, a := range x.Arguments {
			if neverNull(a, emptyIsNull) {
				return true
			}
		}
	}
	return false
}

func stringValue(l *ast.LiteralValue) (string, bool) {
	if !strings.EqualFold(l.Type, "string") {
		return "", false
	}
	s, ok := l.Value.(string)
	return s, ok
}

// repeatableCalls are functions with one result for the same arguments in
// every dialect that has them: aggregates and plain math or text functions.
var repeatableCalls = map[string]bool{
	"COALESCE": true, "COUNT": true, "SUM": true, "AVG": true, "MIN": true, "MAX": true,
	"ABS": true, "ROUND": true, "FLOOR": true, "CEIL": true, "CEILING": true,
	"LOWER": true, "UPPER": true, "LENGTH": true, "NULLIF": true,
	"CHAR_LENGTH": true, "INSTR": true, "LOCATE": true, "STRPOS": true, "CHARINDEX": true, "POSITION": true, "POSITIONUTF8": true,
	"SUBSTR": true, "SUBSTRING": true, "REPLACE": true, "TRIM": true, "LTRIM": true, "RTRIM": true,
}

// repeatable reports whether e can be written more than once with one result:
// columns, literals, casts and arithmetic of them, and repeatableCalls of those.
func repeatable(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.Identifier:
		if x == nil || x.Name == "" || x.Name == "*" || strings.IndexByte("@:$?", x.Name[0]) >= 0 {
			return false
		}
		return !strings.EqualFold(x.Name, "NEXTVAL") && !strings.EqualFold(x.Name, "CURRVAL") &&
			!strings.EqualFold(x.Name, "ROWNUM")
	case *ast.LiteralValue:
		// A repeated placeholder would take another bind value.
		return x != nil && x.Type != "placeholder"
	case *ast.TypedLiteral:
		return x != nil
	case *ast.ParenthesizedExpression:
		return x != nil && repeatable(x.Expr)
	case *ast.UnaryExpression:
		return x != nil && (x.Operator == ast.Minus || x.Operator == ast.Plus) && repeatable(x.Expr)
	case *ast.BinaryExpression:
		if x == nil || x.CustomOp != nil || x.Not {
			return false
		}
		switch x.Operator {
		case "+", "-", "*", "/", "%", "||", "=", "<>", "!=", "<", "<=", ">", ">=", "AND", "OR":
			return repeatable(x.Left) && repeatable(x.Right)
		}
	case *ast.CastExpression:
		return x != nil && repeatable(x.Expr)
	case *ast.KeywordArgument: // POSITION(a IN b)
		return x != nil && repeatable(x.Value)
	case *ast.PositionExpression:
		return x != nil && repeatable(x.Substr) && repeatable(x.Str)
	case *ast.CaseExpression:
		if x == nil || x.Value != nil && !repeatable(x.Value) || x.ElseClause != nil && !repeatable(x.ElseClause) {
			return false
		}
		for _, w := range x.WhenClauses {
			if !repeatable(w.Condition) || !repeatable(w.Result) {
				return false
			}
		}
		return true
	case *ast.FunctionCall:
		if x == nil || x.NameQuote != 0 || x.Over != nil || x.Filter != nil || !repeatableCalls[strings.ToUpper(x.Name)] ||
			len(x.OrderBy) > 0 || len(x.WithinGroup) > 0 || len(x.Parameters) > 0 || x.Extras != nil {
			return false
		}
		for _, a := range x.Arguments {
			if id, ok := a.(*ast.Identifier); ok && id != nil && id.Name == "*" {
				continue // COUNT(*)
			}
			if !repeatable(a) {
				return false
			}
		}
		return true
	}
	return false
}
