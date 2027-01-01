// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strconv"
	"strings"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// The byte screen only enables the existing call walk, which wordsOfMeaning
// enables for XOR. The tree decides
// whether a match was an operator, a quoted name or part of a comment.
func sourceOperatorsNeeded(sql string, from keywords.SQLDialect) bool {
	switch from {
	case dMySQL, dMariaDB:
		return strings.Contains(sql, "<=>") || hasBangNot(sql)
	case dSQLite:
		return strings.Contains(sql, "==") || operatorWord(sql, "notnull") || operatorWord(sql, "is") || sqliteInNeeded(sql) ||
			operatorWord(sql, "null") && operatorWord(sql, "not") // x NOT NULL
	}
	return false
}

// A comparison written with != needs no extra walk.
func hasBangNot(sql string) bool {
	for {
		i := strings.IndexByte(sql, '!')
		if i < 0 {
			return false
		}
		if i+1 == len(sql) || sql[i+1] != '=' {
			return true
		}
		sql = sql[i+2:]
	}
}

func operatorWord(sql, word string) bool {
	for {
		i := indexFold(sql, word)
		if i < 0 {
			return false
		}
		end := i + len(word)
		if (i == 0 || !isWordByte(sql[i-1])) && (end == len(sql) || !isWordByte(sql[end])) {
			return true
		}
		sql = sql[end:]
	}
}

// ClickHouse only supports isNotDistinctFrom in JOIN ON. A subquery in
// the condition starts its own scope.
// https://clickhouse.com/docs/sql-reference/functions/functions-for-nulls#isNotDistinctFrom
func nullSafeJoins(stmt ast.Statement, needed bool) map[*ast.BinaryExpression]bool {
	if !needed {
		return nil
	}
	joins := make(map[*ast.BinaryExpression]bool)
	ast.Inspect(stmt, func(n ast.Node) bool {
		if j, ok := n.(*ast.JoinClause); ok && j.Condition != nil {
			ast.Inspect(j.Condition, func(child ast.Node) bool {
				switch b := child.(type) {
				case *ast.SelectStatement:
					return false
				case *ast.BinaryExpression:
					joins[b] = true
				}
				return true
			})
		}
		return true
	})
	return joins
}

func sourceOperator(e ast.Expression, from, to keywords.SQLDialect, joins map[*ast.BinaryExpression]bool) (ast.Expression, error) {
	if a, ok := e.(*ast.AnyAllExpression); ok && from == dPostgres && to != dGeneric {
		return arrayMembership(a, to)
	}
	if mysqlFamily(from) && !mysqlFamily(to) {
		if u, ok := e.(*ast.UnaryExpression); ok && u.Operator == ast.BangNot {
			if id, ok := withoutParens(u.Expr).(*ast.Identifier); ok && (to == dPostgres || to == dRedshift) {
				// A flag column is boolean there, which has no comparison
				// with 0. NOT column is written the same way.
				return &ast.UnaryExpression{Operator: ast.Not, Expr: id}, nil
			}
			return negate(truthOperand(u.Expr)), nil
		}
		if b, ok := e.(*ast.BinaryExpression); ok && b.Operator == "XOR" {
			return logicalXOR(b, to)
		}
	}
	if from == dSQLite {
		if in, ok := e.(*ast.InExpression); ok && !(to == dClickHouse && hasNullLiteral(in.List)) {
			return sqliteIn(in, to)
		}
	}
	if from == dClickHouse && to != dGeneric {
		if in, ok := e.(*ast.InExpression); ok && hasNullLiteral(in.List) {
			return membershipWithoutNull(in, to)
		}
	}
	b, ok := e.(*ast.BinaryExpression)
	if !ok || b.CustomOp != nil {
		return nil, nil
	}
	switch {
	case from == dSQLite && b.PostfixNull:
		b.PostfixNull = false
		if b.Extras != nil {
			b.Extras.SpacedNotNull = false
		}
		return b, nil
	case from == dSQLite && b.Operator == "==":
		b.Operator = "="
		return b, nil
	case mysqlFamily(from) && b.Operator == "<=>" && !mysqlFamily(to):
		// MySQL TRUE and FALSE are integers. In particular, 2 <=> TRUE
		// is false, whereas SQLite would read 2 IS TRUE as a truth test.
		// https://dev.mysql.com/doc/refman/8.4/en/boolean-literals.html
		// https://mariadb.com/kb/en/boolean-literals/
		b.Left, b.Right = booleanNumber(b.Left), booleanNumber(b.Right)
	case from == dSQLite && (b.Operator == "IS" || b.Operator == "IS NOT"):
		// SQLite tests truth when TRUE or FALSE is on the right.
		// https://www.sqlite.org/lang_expr.html#boolean_expressions
		if l, ok := withoutParens(b.Right).(*ast.LiteralValue); ok && l.Type == "bool" {
			cond := booleanNumber(b.Left)
			if !isCondition(cond) {
				cond = opExpr(cond, "<>", intLiteral("0"))
			}
			if strings.EqualFold(l.TokenLiteral(), "FALSE") {
				cond = negate(cond)
			}
			want := "1"
			if b.Operator == "IS NOT" {
				want = "0"
			}
			return opExpr(caseWhen(cond, intLiteral("1"), intLiteral("0")), "=", intLiteral(want)), nil
		}
	default:
		return nil, nil
	}
	return nullSafeComparison(b, to, joins[b])
}

func booleanNumber(e ast.Expression) ast.Expression {
	if l, ok := withoutParens(e).(*ast.LiteralValue); ok && l.Type == "bool" {
		if strings.EqualFold(l.TokenLiteral(), "TRUE") {
			return intLiteral("1")
		}
		return intLiteral("0")
	}
	return e
}

func opExpr(left ast.Expression, op string, right ast.Expression) *ast.BinaryExpression {
	return &ast.BinaryExpression{Left: left, Operator: op, Right: right}
}

// MySQL <=> and SQLite IS count two NULLs as equal. The target stage
// lowers the standard spelling to DECODE or EXISTS on older engines.
// https://dev.mysql.com/doc/refman/8.4/en/comparison-operators.html
// https://mariadb.com/kb/en/null-safe-equal/
// https://www.sqlite.org/lang_expr.html#operators_and_parse_affecting_attributes
// https://www.postgresql.org/docs/current/functions-comparison.html
// https://docs.snowflake.com/en/sql-reference/functions/is-distinct-from
// https://cloud.google.com/bigquery/docs/reference/standard-sql/operators#is_distinct_from_operator
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/DECODE.html
// https://learn.microsoft.com/en-us/sql/t-sql/language-elements/set-operators-except-and-intersect-transact-sql
func nullSafeComparison(b *ast.BinaryExpression, to keywords.SQLDialect, join bool) (ast.Expression, error) {
	distinct := b.Operator == "IS NOT"
	// Oracle converts an empty string to NULL before DECODE.
	// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Nulls.html
	if to == dOracle {
		for _, side := range []ast.Expression{b.Left, b.Right} {
			if text, ok := stringLiteral(withoutParens(side)); ok && text == "" {
				return nil, &UnsupportedConstructError{Construct: b.Operator + " with an empty string", Pos: b.Pos, Target: to, Hint: "use a value distinct from NULL in Oracle"}
			}
		}
	}
	switch to {
	case dSQLite:
		b.Operator = "IS"
	case dMySQL, dMariaDB:
		b.Operator = "<=>"
		if distinct {
			return negate(b), nil
		}
	case dSQLServer:
		if hasAggregate(b.Left) || hasAggregate(b.Right) {
			return nil, &UnsupportedConstructError{Construct: b.Operator + " with an aggregate", Pos: b.Pos, Target: to, Hint: "compute the aggregate in a subquery first"}
		}
		fallthrough
	case dPostgres, dSnowflake, dBigQuery, dOracle, dGeneric:
		b.Operator = "IS NOT DISTINCT FROM"
		if distinct {
			b.Operator = "IS DISTINCT FROM"
		}
	case dClickHouse, dRedshift:
		// Use CASE without relying on IS DISTINCT FROM in Redshift. When one
		// side is NULL the disjunction is unknown, so supply false explicitly.
		// https://docs.aws.amazon.com/redshift/latest/dg/c_unsupported-postgresql-functions.html
		// https://clickhouse.com/docs/sql-reference/functions/functions-for-nulls#coalesce
		var out ast.Expression
		if to == dClickHouse && join {
			out = &ast.FunctionCall{Name: "isNotDistinctFrom", Arguments: []ast.Expression{b.Left, b.Right}}
		} else {
			l, r, err := repeatOperands(b, to)
			if err != nil {
				return nil, err
			}
			null := func(e ast.Expression) ast.Expression {
				return opExpr(rules.IsNullOperand(e), "IS NULL", &ast.LiteralValue{Type: "null"})
			}
			both := opExpr(null(l), "AND", null(r))
			b.Operator = "="
			cond := opExpr(b, "OR", paren(both))
			if to == dRedshift {
				out = caseWhen(cond, trueLiteral(), &ast.LiteralValue{Type: "bool", Value: "FALSE"})
			} else {
				out = &ast.FunctionCall{Name: "coalesce", Arguments: []ast.Expression{cond, intLiteral("0")}}
			}
		}
		if distinct {
			return negate(out), nil
		}
		return out, nil
	}
	return b, nil
}

func repeatableOperand(e ast.Expression) bool {
	switch x := withoutParens(e).(type) {
	case *ast.UnaryExpression:
		if x.Operator == ast.Not {
			return repeatableOperand(x.Expr)
		}
	case *ast.BinaryExpression:
		if x.Operator == "IS NULL" {
			return repeatableOperand(x.Left)
		}
		if x.Operator == "AND" || x.Operator == "OR" {
			return repeatableOperand(x.Left) && repeatableOperand(x.Right)
		}
	}
	return repeatable(e)
}

func repeatOperands(b *ast.BinaryExpression, to keywords.SQLDialect) (ast.Expression, ast.Expression, error) {
	if !tooLargeToRepeat(b) && repeatableOperand(b.Left) && repeatableOperand(b.Right) {
		l, ok := cloneExpression(b.Left)
		r, ok2 := cloneExpression(b.Right)
		if ok && ok2 {
			return l, r, nil
		}
	}
	return nil, nil, &UnsupportedConstructError{Construct: b.Operator + " with an operand that cannot be repeated", Pos: b.Pos, Target: to, Hint: "compute each operand once in a subquery"}
}

// A populated parenthesized list needs no rewrite.
func sqliteInNeeded(sql string) bool {
	for {
		i := indexFold(sql, "in")
		if i < 0 {
			return false
		}
		rest := sql[i+2:]
		if (i == 0 || !isWordByte(sql[i-1])) && (len(rest) == 0 || !isWordByte(rest[0])) {
			tail := strings.TrimSpace(rest)
			if !strings.HasPrefix(tail, "(") {
				return true
			}
			tail = strings.TrimSpace(tail[1:])
			if strings.HasPrefix(tail, ")") || strings.HasPrefix(tail, "/*") || strings.HasPrefix(tail, "--") {
				return true
			}
		}
		sql = rest
	}
}

// SQLite defines an empty IN even for a NULL operand. A table name
// denotes a SELECT * subquery.
// https://www.sqlite.org/lang_expr.html#the_in_and_not_in_operators
func sqliteIn(in *ast.InExpression, to keywords.SQLDialect) (ast.Expression, error) {
	if in.Subquery != nil {
		return in, nil
	}
	if len(in.List) == 0 {
		n := "0"
		if in.Not {
			n = "1"
		}
		return opExpr(intLiteral("1"), "=", intLiteral(n)), nil
	}
	if !in.Bare {
		return in, nil
	}
	id, ok := in.List[0].(*ast.Identifier)
	if !ok {
		return nil, &UnsupportedConstructError{Construct: "IN table function", Pos: in.Pos, Target: to, Hint: "write an explicit subquery for the target"}
	}
	table := ast.TableReference{Name: id.Name, NameQuote: id.Quotes}
	if id.Table != "" {
		table.Name = id.Table + "." + id.Name
	}
	dots := id.NameDots()
	if count := strings.Count(id.Name, "."); count > 0 && dots == 0 {
		var ok bool
		dots, ok = dots.AppendPart(count, true)
		if !ok {
			return nil, &UnsupportedConstructError{Construct: "IN " + id.Name, Pos: in.Pos, Target: to, Hint: "use a table name with fewer embedded dots"}
		}
		table.NameQuote = table.NameQuote.WithPart(0)
	}
	table.SetNameDots(dots)
	in.List, in.Bare = nil, false
	in.Subquery = &ast.SelectStatement{Columns: []ast.Expression{&ast.Identifier{Name: "*"}}, From: []ast.TableReference{table}}
	return in, nil
}

// MySQL and MariaDB treat zero as false and other numbers as true.
// Comparing with zero preserves unknown for both ! and XOR.
// https://dev.mysql.com/doc/refman/8.4/en/logical-operators.html
// https://mariadb.com/kb/en/xor/
// https://mariadb.com/kb/en/not/
func truthOperand(e ast.Expression) ast.Expression {
	e = withoutParens(e)
	if isCondition(e) {
		return e
	}
	return opExpr(booleanNumber(e), "<>", intLiteral("0"))
}

// Oracle and SQL Server predicates cannot be compared directly. Both
// occurrences of each operand must have the same value.
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Conditions.html
// https://learn.microsoft.com/en-us/sql/t-sql/language-elements/comparison-operators-transact-sql
func logicalXOR(b *ast.BinaryExpression, to keywords.SQLDialect) (ast.Expression, error) {
	l, r := truthOperand(b.Left), truthOperand(b.Right)
	if to != dSQLServer && to != dOracle {
		return opExpr(paren(l), "<>", paren(r)), nil
	}
	a, c, err := repeatOperands(b, to)
	if err != nil {
		return nil, err
	}
	left := opExpr(paren(l), "AND", negate(r))
	right := opExpr(negate(truthOperand(a)), "AND", paren(truthOperand(c)))
	return opExpr(paren(left), "OR", paren(right)), nil
}

func hasSQLModifier(sql string) bool {
	for {
		i := strings.IndexByte(sql, '_')
		if i < 0 {
			return false
		}
		if i >= 3 && strings.EqualFold(sql[i-3:i], "sql") {
			return true
		}
		sql = sql[i+1:]
	}
}

// Cache and result-size hints affect the plan. SQL_CALC_FOUND_ROWS
// changes what the next FOUND_ROWS() observes even across statements.
// https://dev.mysql.com/doc/refman/8.4/en/select.html
// https://dev.mysql.com/doc/refman/8.4/en/information-functions.html#function_found-rows
// https://mariadb.com/kb/en/select/
// https://mariadb.com/kb/en/found_rows/
func (q *queryForms) selectModifiers(s *ast.SelectStatement) {
	mods := s.Extras.SelectModifiers
	kept := mods[:0]
	for _, m := range mods {
		if strings.HasPrefix(m, "SQL_") {
			if mysqlFamily(q.to) || q.to == dGeneric {
				kept = append(kept, m)
				continue
			}
			if m == "SQL_CALC_FOUND_ROWS" {
				q.refuse(s.Pos, m, "compute the unbounded count separately instead of calling FOUND_ROWS()")
			}
		}
		if !planModifier(m) {
			kept = append(kept, m)
		}
	}
	s.Extras.SelectModifiers = kept
}

// Equality against ANY and inequality against ALL have the same
// three-valued logic as IN and NOT IN over a nonempty list.
// https://www.postgresql.org/docs/current/functions-comparisons.html
func arrayMembership(a *ast.AnyAllExpression, to keywords.SQLDialect) (ast.Expression, error) {
	if _, sub := a.Array.(*ast.SubqueryExpression); sub {
		return a, nil
	}
	all := a.Quantifier == "ALL" && a.Operator == "<>"
	anyMatch := a.Quantifier == "ANY" && a.Operator == "="
	if arr, ok := a.Array.(*ast.ArrayConstructorExpression); ok && (all || anyMatch) && len(arr.Elements) > 0 && !arr.Bracket {
		valid := true
		for _, e := range arr.Elements {
			if text, ok := stringLiteral(withoutParens(e)); to == dOracle && ok && text == "" {
				// Oracle reads an empty string as NULL.
				// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Nulls.html
				return nil, &UnsupportedConstructError{Construct: a.Quantifier + " with an empty string", Pos: a.Pos, Target: to, Hint: "use a value distinct from NULL in Oracle"}
			}
			if !arrayConstant(e) {
				valid = false
				break
			}
		}
		if valid {
			in := &ast.InExpression{Expr: a.Expr, List: arr.Elements, Not: all, Pos: a.Pos}
			if to == dClickHouse {
				return clickHouseMembership(in)
			}
			return in, nil
		}
	}
	return nil, &UnsupportedConstructError{Construct: hzArrayQuantifier.name, Pos: a.Pos, Target: to, Hint: "use = ANY or <> ALL with an ARRAY of constants, or write a subquery"}
}

// listsNull reports whether sql may write NULL as an item between commas or
// parentheses. A comment can stand between them.
func listsNull(sql string) bool {
	commented := strings.Contains(sql, "--") || strings.Contains(sql, "/*") || strings.IndexByte(sql, '#') >= 0
	for i := 0; i+4 <= len(sql); i++ {
		if sql[i]|0x20 != 'n' || !strings.EqualFold(sql[i:i+4], "null") {
			continue
		}
		if commented {
			return true
		}
		before := strings.TrimRight(sql[:i], " \t\r\n")
		after := strings.TrimLeft(sql[i+4:], " \t\r\n")
		if before != "" && after != "" && (before[len(before)-1] == '(' || before[len(before)-1] == ',') && (after[0] == ')' || after[0] == ',') {
			return true
		}
	}
	return false
}

func hasNullLiteral(list []ast.Expression) bool {
	for _, e := range list {
		if isNull(e) {
			return true
		}
	}
	return false
}

// isNull reports whether e is NULL, also in parentheses or with a sign.
func isNull(e ast.Expression) bool {
	switch x := withoutParens(e).(type) {
	case *ast.LiteralValue:
		return x.Type == "null"
	case *ast.UnaryExpression:
		return (x.Operator == ast.Minus || x.Operator == ast.Plus) && isNull(x.Expr)
	}
	return false
}

func listWithoutNull(list []ast.Expression) []ast.Expression {
	kept := make([]ast.Expression, 0, len(list))
	for _, e := range list {
		if !isNull(e) {
			kept = append(kept, e)
		}
	}
	return kept
}

// ClickHouse skips a NULL in the list, where other engines return unknown
// unless another value matches.
// https://clickhouse.com/docs/sql-reference/operators/in#null-processing
func membershipWithoutNull(in *ast.InExpression, to keywords.SQLDialect) (ast.Expression, error) {
	kept := listWithoutNull(in.List)
	if len(kept) == 0 {
		return nil, &UnsupportedConstructError{Construct: "IN (NULL)", Pos: in.Pos, Target: to, Hint: "ClickHouse finds no match in this list; write IS NULL or IS NOT NULL"}
	}
	in.List = kept
	return in, nil
}

// ClickHouse normally treats NULL as a failed IN match. PostgreSQL
// returns unknown when no match is found and either side contains NULL.
// https://clickhouse.com/docs/sql-reference/operators/in#null-processing
func clickHouseMembership(in *ast.InExpression) (ast.Expression, error) {
	null := &ast.LiteralValue{Type: "null"}
	kept := listWithoutNull(in.List)
	if len(kept) == 0 {
		return null, nil
	}
	if len(kept) != len(in.List) {
		// Only a definite match can give a non-NULL result. A column or
		// parameter stays in the list: it can be that match.
		result := "1"
		if in.Not {
			result = "0"
		}
		in.List, in.Not = kept, false
		return caseWhen(in, intLiteral(result), null), nil
	}
	if neverNull(in.Expr, false) {
		return in, nil
	}
	if repeatable(in.Expr) && !tooLargeToRepeat(in.Expr) {
		if again, ok := cloneExpression(in.Expr); ok {
			return caseWhen(opExpr(rules.IsNullOperand(again), "IS NULL", null), &ast.LiteralValue{Type: "null"}, in), nil
		}
	}
	return nil, &UnsupportedConstructError{Construct: hzArrayQuantifier.name, Pos: in.Pos, Target: dClickHouse, Hint: "compute the left operand once in a subquery before checking for NULL"}
}

func arrayConstant(e ast.Expression) bool {
	switch x := withoutParens(e).(type) {
	case *ast.LiteralValue:
		return x.Type != "placeholder"
	case *ast.TypedLiteral:
		return true
	case *ast.UnaryExpression:
		l, ok := withoutParens(x.Expr).(*ast.LiteralValue)
		return ok && (x.Operator == ast.Plus || x.Operator == ast.Minus) && l.Type != "placeholder"
	}
	return false
}

// A date through the 28th exists in every destination month. SQLite
// otherwise rolls overflow forward, Oracle can raise ORA-01839, and
// ADD_MONTHS also moves the last day of a short month to a later day.
// Oracle interval literals default to two digits in the leading field.
// https://www.sqlite.org/lang_datefunc.html
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Literals.html
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/ADD_MONTHS.html
// https://www.postgresql.org/docs/current/functions-datetime.html
// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html#function_date-add
// https://mariadb.com/kb/en/date_add/
// https://docs.snowflake.com/en/sql-reference/data-types-datetime
// https://docs.aws.amazon.com/redshift/latest/dg/r_interval_data_types.html
// https://cloud.google.com/bigquery/docs/reference/standard-sql/operators#interval_arithmetic_operators
// https://clickhouse.com/docs/sql-reference/functions/date-time-functions
func (s dateShift) literalShift(date *ast.TypedLiteral, from, to keywords.SQLDialect) (ast.Expression, error) {
	switch s.unit {
	case "DAY", "WEEK", "MONTH", "YEAR":
	default:
		return s.write(to)
	}
	base, err := time.Parse(time.DateOnly, date.Value)
	if err != nil || base.Year() < 1 {
		return s.refuse(to, "use a valid DATE 'YYYY-MM-DD' without a time part")
	}
	amount := withoutParens(s.amount)
	if u, ok := amount.(*ast.UnaryExpression); ok && u.Operator == ast.Plus {
		amount = u.Expr
	}
	n, ok := intValue(amount)
	// Even the smallest supported unit cannot span more than 10,000 years.
	if !ok || n < -366*10000 || n > 366*10000 {
		return s.refuse(to, "use a whole number of units within the calendar range")
	}
	if s.subtract {
		n = -n
	}
	if s.unit == "WEEK" {
		n *= 7
		s.unit = "DAY"
	}
	var result time.Time
	switch s.unit {
	case "DAY":
		result = base.AddDate(0, 0, n)
	case "MONTH":
		result = base.AddDate(0, n, 0)
	case "YEAR":
		result = base.AddDate(n, 0, 0)
	}
	// MySQL DATE starts at 1000. ClickHouse Date counts unsigned days
	// from 1970 and ends on 2149-06-06.
	// https://dev.mysql.com/doc/refman/8.4/en/datetime.html
	// https://mariadb.com/kb/en/date/
	// https://clickhouse.com/docs/sql-reference/data-types/date
	if result.Year() < 1 || result.Year() > 9999 || mysqlFamily(from) && (base.Year() < 1000 || result.Year() < 1000) ||
		from == dClickHouse && (base.Unix() < 0 || base.Unix()/86400 > 65535 || result.Unix() < 0 || result.Unix()/86400 > 65535) {
		return s.refuse(to, "keep the result in the supported date range")
	}
	if s.unit != "DAY" && base.Day() > 28 {
		return s.refuse(to, "choose an explicit policy for the last days of the month")
	}
	num := strconv.Itoa(n)
	if to == dSQLite {
		if n >= 0 {
			num = "+" + num
		}
		return call("date", stringLiteralOf(date.Value), stringLiteralOf(num+" "+strings.ToLower(s.unit)+"s")), nil
	}
	op := "+"
	if n < 0 {
		op = "-"
		num = num[1:]
	}
	if s.unit == "DAY" {
		return opExpr(s.base, op, call("NUMTODSINTERVAL", intLiteral(num), stringLiteralOf("DAY"))), nil
	}
	if len(num) > 2 {
		return s.refuse(to, "use an explicit Oracle interval precision for more than two digits")
	}
	return opExpr(s.base, op, &ast.IntervalExpression{Value: num, Qualifier: s.unit}), nil
}
