// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// The byte screen only enables the existing call walk. The tree decides
// whether a match was an operator, a quoted name or part of a comment.
func sourceOperatorsNeeded(sql string, from keywords.SQLDialect) bool {
	switch from {
	case dMySQL, dMariaDB:
		return strings.Contains(sql, "<=>")
	case dSQLite:
		return operatorWord(sql, "is")
	}
	return false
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
	b, ok := e.(*ast.BinaryExpression)
	if !ok || b.CustomOp != nil {
		return nil, nil
	}
	switch {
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

func repeatOperands(b *ast.BinaryExpression, to keywords.SQLDialect) (ast.Expression, ast.Expression, error) {
	if !tooLargeToRepeat(b) && repeatable(b.Left) && repeatable(b.Right) {
		l, ok := cloneExpression(b.Left)
		r, ok2 := cloneExpression(b.Right)
		if ok && ok2 {
			return l, r, nil
		}
	}
	return nil, nil, &UnsupportedConstructError{Construct: b.Operator + " with an operand that cannot be repeated", Pos: b.Pos, Target: to, Hint: "compute each operand once in a subquery"}
}
