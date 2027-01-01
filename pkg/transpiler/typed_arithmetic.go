// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// read returns the types in stmt, which must still be as the source wrote it: a
// call of the target, such as CAST(strftime('%Y', d) AS INTEGER) for a numeric
// EXTRACT, has another type. It is nil when no type is needed.
func (env *columnTypesEnv) read(stmt ast.Statement) *statementTypes {
	if !env.arithmetic {
		return nil
	}
	types := newStatementTypes(env)
	root := columnScope{statementTypes: types}
	root.query(stmt)
	env.define(stmt)
	return types
}

// translate replaces children before parents. The ordinary rules still handle
// expressions without column types.
func (env *columnTypesEnv) translate(stmt ast.Statement, types *statementTypes, to keywords.SQLDialect) error {
	if types == nil {
		return nil
	}
	casts := len(types.casts) > 0 && rules.IntegerCastDiffers(env.from, to)
	if len(types.operands) == 0 && !casts {
		return nil
	}
	var found []*UnsupportedConstructError
	err := rules.RewriteExpressions(stmt, func(e ast.Expression) (ast.Expression, error) {
		if c, ok := e.(*ast.CastExpression); ok && casts {
			if _, fraction := types.casts[c]; fraction {
				rules.WholeOperand(c, env.from, to)
			}
			return e, nil
		}
		b, ok := e.(*ast.BinaryExpression)
		if !ok {
			return e, nil
		}
		pair, known := types.operands[b]
		if !known {
			return e, nil
		}
		l, r := pair[0], pair[1]
		switch b.Operator {
		case "/":
			out, err := typedDivision(b, l, r, env.from, to)
			if err != nil {
				found = append(found, err)
			}
			return out, nil
		case "+", "-":
			out, err := typedDateArithmetic(b, l, r, env.from, to)
			if err != nil {
				found = append(found, err)
			}
			return out, nil
		}
		return e, nil
	})
	if err != nil {
		return err
	}
	return allFound(found)
}

func typedDivision(b *ast.BinaryExpression, l, r columnKind, from, to keywords.SQLDialect) (ast.Expression, *UnsupportedConstructError) {
	// An exact SUM over whole inputs may become an integer SUM on the target.
	// https://dev.mysql.com/doc/refman/8.4/en/aggregate-functions.html#function_sum
	// https://www.postgresql.org/docs/current/functions-aggregate.html
	// https://learn.microsoft.com/en-us/sql/t-sql/functions/sum-transact-sql
	// https://docs.aws.amazon.com/redshift/latest/dg/r_SUM.html
	// https://www.sqlite.org/lang_aggfunc.html
	if rules.SlashTruncates(to) && (l == decimalSumKind && (r.whole() || r == decimalSumKind) || r == decimalSumKind && l.whole()) {
		return rules.PromoteDividend(b), nil
	}
	if l.whole() && r.whole() {
		// https://www.postgresql.org/docs/current/functions-math.html
		// https://learn.microsoft.com/en-us/sql/t-sql/language-elements/divide-transact-sql
		// https://docs.aws.amazon.com/redshift/latest/dg/r_numeric_computations201.html
		// https://www.sqlite.org/lang_expr.html#operators_and_parse_affecting_attributes
		// https://dev.mysql.com/doc/refman/8.4/en/arithmetic-functions.html
		// https://mariadb.com/docs/server/reference/sql-structure/operators/arithmetic-operators/division-operator
		// https://clickhouse.com/docs/sql-reference/functions/arithmetic-functions
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/operators#arithmetic_operators
		// https://docs.snowflake.com/en/sql-reference/operators-arithmetic
		// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/Arithmetic-Operators.html
		if rules.SlashTruncates(from) && rules.SlashExact(to) {
			// Leave literal and cast quotients to the plan so TRUNC is applied once.
			if !rules.IsIntSlash(b) {
				return rules.TruncatedSlash(b, to), nil
			}
		} else if rules.SlashExact(from) && rules.SlashTruncates(to) {
			return rules.PromoteDividend(b), nil
		} else if rules.SlashTruncates(from) && rules.SlashTruncates(to) && from != to {
			b.Left, b.Right = wholeCall(b.Left, l, from, to), wholeCall(b.Right, r, from, to)
			return b, nil
		}
	}
	if from == dSQLite && rules.SlashTruncates(to) && to != dSQLite && (isRealMod(b.Left) || isRealMod(b.Right)) {
		return rules.PromoteDividend(b), nil
	}
	if to == dSQLite && from != dSQLite && l.number() && r.number() && (l == floatKind) != (r == floatKind) {
		// A CASE or COALESCE of a whole number and a float has the type of
		// each value in SQLite.
		return rules.PromoteDividend(b), nil
	}
	if !exactNumber(l) || !exactNumber(r) || l.whole() && r.whole() {
		return b, nil
	}
	// SQLite stores 10.00 as an integer in a NUMERIC column, so 10.00 / 4 is 2
	// there and 7.50 / 4 is 1.875. ClickHouse cuts a decimal quotient to the
	// scale of the dividend. Multiplying by a real first keeps the fraction in
	// both; as a source, neither has an equal elsewhere.
	// https://www.sqlite.org/datatype3.html#operators
	// https://clickhouse.com/docs/sql-reference/data-types/decimal#operations-and-result-type
	switch from {
	case dSQLite:
		return b, &UnsupportedConstructError{Construct: "sqlite decimal division " + b.SQL(), Pos: b.Pos, Target: to, Hint: "SQLite divides stored whole values as integers; write amount * 1.0 / n to keep the fraction"}
	case dClickHouse:
		return b, &UnsupportedConstructError{Construct: "clickhouse decimal division " + b.SQL(), Pos: b.Pos, Target: to, Hint: "ClickHouse cuts the result to the scale of the dividend; write amount * 1.0 / n to keep the fraction"}
	}
	if to == dSQLite || to == dClickHouse {
		return rules.PromoteDividend(b), nil
	}
	return b, nil
}

// wholeCall casts a call that is a whole number in the source and a fraction in
// the target, where it would make the division exact.
// https://www.sqlite.org/lang_mathfunc.html#mod
// https://www.postgresql.org/docs/current/functions-math.html
// https://docs.aws.amazon.com/redshift/latest/dg/r_SIGN.html
func wholeCall(e ast.Expression, k columnKind, from, to keywords.SQLDialect) ast.Expression {
	f, ok := withoutParens(e).(*ast.FunctionCall)
	if !ok || f.NameQuote != 0 {
		return e
	}
	name := strings.ToUpper(f.Name)
	if (to == dPostgres || to == dRedshift) && name == "SUM" && (k == bigintKind || from == dSQLite) {
		return castAs(f, "BIGINT") // numeric there
	}
	if to == dSQLite && name == "MOD" || (to == dPostgres || to == dRedshift) && name == "SIGN" {
		return castAs(f, "INTEGER")
	}
	return e
}

// isRealMod reports whether e is SQLite's MOD(), which gives 1.0 for whole
// numbers too.
func isRealMod(e ast.Expression) bool {
	f, ok := withoutParens(e).(*ast.FunctionCall)
	return ok && f.NameQuote == 0 && strings.EqualFold(f.Name, "MOD")
}

// exactNumber reports whether k is a whole or decimal number, not a floating
// point one.
func exactNumber(k columnKind) bool {
	return k.whole() || k == decimalKind || k == decimalSumKind
}

func typedDateArithmetic(b *ast.BinaryExpression, l, r columnKind, from, to keywords.SQLDialect) (ast.Expression, *UnsupportedConstructError) {
	if l == datetimeKind && r == datetimeKind {
		// PostgreSQL and Redshift give an interval, Oracle a number of days.
		// MySQL and SQLite subtract the numbers they read from the text.
		if b.Operator == "-" && from != to && (from == dOracle || (from == dPostgres || from == dRedshift) && (mysqlFamily(to) || to == dSQLite)) {
			return b, &UnsupportedConstructError{Construct: "timestamp difference " + b.SQL(), Pos: b.Pos, Target: to, Hint: "use the target's date difference function with the unit you need"}
		}
		return b, nil
	}
	if l != dateKind && r != dateKind {
		return b, nil
	}
	// MySQL and MariaDB coerce dates to numbers in ordinary arithmetic.
	// https://dev.mysql.com/doc/refman/8.4/en/type-conversion.html
	// https://mariadb.com/docs/server/reference/sql-functions/string-functions/type-conversion
	if mysqlFamily(from) && !mysqlFamily(to) {
		return b, &UnsupportedConstructError{Construct: string(from) + " date arithmetic " + b.Operator, Pos: b.Pos, Target: to, Hint: "write the numeric conversion of the date explicitly"}
	}
	// Calendar day offsets and differences require date-only operands.
	// https://www.postgresql.org/docs/current/functions-datetime.html
	// https://docs.snowflake.com/en/sql-reference/functions/datediff
	// https://cloud.google.com/bigquery/docs/reference/standard-sql/operators#date_arithmetics_operators
	// https://clickhouse.com/docs/sql-reference/functions/arithmetic-functions
	// https://docs.aws.amazon.com/redshift/latest/dg/r_Dateparts_for_datetime_functions.html
	if !rules.DateAddsDays(from) {
		return b, nil
	}
	// BigQuery subtracts two dates to produce an interval. DATE_DIFF counts days.
	// https://cloud.google.com/bigquery/docs/reference/standard-sql/operators#datetime_subtraction
	// https://cloud.google.com/bigquery/docs/reference/standard-sql/date_functions#date_diff
	if l == dateKind && r == dateKind && b.Operator == "-" {
		if from == dBigQuery {
			return b, &UnsupportedConstructError{Construct: b.SQL(), Pos: b.Pos, Target: to, Hint: "use DATE_DIFF for a count of days or construct the target interval explicitly"}
		}
		if to == dBigQuery {
			return &ast.FunctionCall{Name: "DATE_DIFF", Arguments: []ast.Expression{b.Left, b.Right, &ast.Identifier{Name: "DAY"}}, Pos: b.Pos}, nil
		}
	}
	if !mysqlFamily(to) && to != dSQLServer && to != dSQLite {
		return b, nil
	}
	// https://dev.mysql.com/doc/refman/8.4/en/date-and-time-functions.html
	// https://mariadb.com/docs/server/reference/sql-functions/date-time-functions/date_add
	// https://learn.microsoft.com/en-us/sql/t-sql/functions/dateadd-transact-sql
	// https://learn.microsoft.com/en-us/sql/t-sql/functions/datediff-transact-sql
	// https://www.sqlite.org/lang_datefunc.html
	switch {
	case l == dateKind && r == dateKind && b.Operator == "-":
		return rules.DateDiff(b.Left, b.Right, to), nil
	case l == dateKind && r.whole():
		return rules.AddDays(b.Left, b.Right, b.Operator == "-", to), nil
	case r == dateKind && l.whole() && b.Operator == "+":
		return rules.AddDays(b.Right, b.Left, false, to), nil
	}
	return b, &UnsupportedConstructError{Construct: b.SQL(), Pos: b.Pos, Target: to, Hint: "use an explicit date function with the intended unit and time precision"}
}
