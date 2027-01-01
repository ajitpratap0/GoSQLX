// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// textAggregate separates the per-row value from the delimiter between rows.
// The order already includes the keys and NULL placement from null_ordering.go.
type textAggregate struct {
	value, separator ast.Expression
	distinct         bool
	order            []ast.OrderByExpression
	filter           ast.Expression
	over             *ast.WindowSpec
	overflow         string
}

func translateTextAggregates(stmt ast.Statement, from, to keywords.SQLDialect) error {
	if to == dGeneric {
		return nil
	}
	var found []*UnsupportedConstructError
	_ = rules.RewriteExpressions(stmt, func(e ast.Expression) (ast.Expression, error) {
		f, ok := e.(*ast.FunctionCall)
		if !ok || f == nil || f.NameQuote != 0 || !builtInTextAggregate(f.Name, from) || f.DialectExtras().DBLink != "" {
			return e, nil
		}
		a, why := readTextAggregate(f, from, to)
		if why != "" {
			construct := strings.ToUpper(f.Name) + "()"
			if f.Distinct {
				construct += " with DISTINCT"
			}
			if f.DialectExtras().Limit != nil {
				construct += " with LIMIT"
			}
			found = append(found, &UnsupportedConstructError{Construct: construct, Pos: f.Pos, Target: to, Hint: why})
			return e, nil
		}
		out, refusal := a.write(f, from, to)
		if refusal != nil {
			found = append(found, refusal)
			return e, nil
		}
		return out, nil
	})
	return allFound(found)
}

// SQLite also accepts STRING_AGG. ClickHouse accepts the two aliases of
// groupConcat. Other engines can have user functions with these names.
// https://www.sqlite.org/lang_aggfunc.html
// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/groupconcat
func builtInTextAggregate(name string, from keywords.SQLDialect) bool {
	switch strings.ToUpper(name) {
	case "GROUPCONCAT":
		return from == dClickHouse
	case "GROUP_CONCAT":
		return mysqlFamily(from) || from == dSQLite || from == dClickHouse
	case "STRING_AGG":
		return from == dPostgres || from == dBigQuery || from == dSQLServer || from == dSQLite || from == dClickHouse
	case "LISTAGG":
		return from == dOracle || from == dSnowflake || from == dRedshift
	}
	return false
}

func readTextAggregate(f *ast.FunctionCall, from, to keywords.SQLDialect) (textAggregate, string) {
	a := textAggregate{distinct: f.Distinct, order: f.OrderBy, filter: f.Filter, over: f.Over}
	if len(f.WithinGroup) > 0 {
		if len(a.order) > 0 {
			return a, "use only one aggregate ordering"
		}
		a.order = f.WithinGroup
	}
	x := f.DialectExtras()
	// BigQuery LIMIT selects input rows before concatenation.
	// https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/aggregate-function-calls
	if x.Limit != nil {
		return a, "apply the aggregate LIMIT in a subquery first"
	}
	args := f.Arguments
	// ClickHouse also writes groupConcat(separator, limit)(x).
	if from == dClickHouse && len(f.Parameters) == 1 && len(args) == 1 {
		args = []ast.Expression{args[0], f.Parameters[0]}
	} else if len(f.Parameters) > 0 {
		return a, "limit the values in a subquery first"
	}
	if x.Keep != nil || x.Having != nil || x.NullsInside != "" || f.NullTreatment != "" {
		return a, "apply the aggregate modifiers in a subquery first"
	}
	// Oracle defaults to an error on overflow. A filler or count belongs
	// to TRUNCATE and must never become part of the value or delimiter.
	// https://docs.oracle.com/en/database/oracle/oracle-database/26/sqlrf/LISTAGG.html
	for i, arg := range args {
		if k, ok := arg.(*ast.KeywordArgument); ok {
			if from != dOracle || !strings.HasPrefix(k.Keyword, "ON OVERFLOW ") {
				return a, "use a value and a separator without argument modifiers"
			}
			a.overflow = k.Keyword
			args = args[:i]
			break
		}
	}
	if len(args) == 0 {
		return a, "supply a value to aggregate"
	}
	a.value = args[0]
	// MySQL and MariaDB concatenate the expressions of each row first.
	// Both skip rows with a NULL argument and default to a comma. Their
	// group_concat_max_len setting can truncate the result.
	// https://dev.mysql.com/doc/refman/8.4/en/aggregate-functions.html#function_group-concat
	// https://mariadb.com/docs/server/reference/sql-functions/aggregate-functions/group_concat
	if mysqlFamily(from) {
		// ORDER BY 1 names the first argument; elsewhere it is a constant.
		if !mysqlFamily(to) {
			for i, key := range a.order {
				if n, ok := intValue(key.Expression); ok && n >= 1 && n <= len(args) {
					c, ok := cloneExpression(args[n-1])
					if !ok {
						return a, "order by the expression instead of its position"
					}
					a.order[i].Expression = c
				}
			}
		}
		if len(args) > 1 && !(mysqlFamily(to) && a.distinct) {
			if a.distinct {
				return a, "deduplicate the input tuples first because different tuples can concatenate to the same string"
			}
			c := call("CONCAT", args...)
			c.Pos = f.Pos
			var err error
			a.value, err = translateConcat(c, from, to)
			if err != nil {
				return a, "concatenate the expressions in a subquery that skips rows with a NULL argument"
			}
			// Redshift and Oracle CONCAT take two arguments.
			// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/CONCAT.html
			// https://docs.aws.amazon.com/redshift/latest/dg/r_CONCAT.html
			if (to == dRedshift || to == dOracle) && len(args) > 2 && a.value == c {
				a.value = joined(args, "||", "")
			}
		}
		a.separator = stringLiteralOf(",")
		if x.Separator != nil {
			a.separator = x.Separator
		}
		return a, ""
	}
	if len(args) > 2 || x.Separator != nil {
		return a, "supply one value and at most one separator argument"
	}
	if len(args) == 2 {
		a.separator = args[1]
	} else {
		switch from {
		// SQLite GROUP_CONCAT and BigQuery STRING_AGG default to a comma.
		// https://www.sqlite.org/lang_aggfunc.html
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/aggregate_functions#string_agg
		case dSQLite, dBigQuery:
			a.separator = stringLiteralOf(",")
		// LISTAGG and ClickHouse groupConcat default to no delimiter.
		// https://docs.oracle.com/en/database/oracle/oracle-database/26/sqlrf/LISTAGG.html
		// https://docs.snowflake.com/en/sql-reference/functions/listagg
		// https://docs.aws.amazon.com/redshift/latest/dg/r_LISTAGG.html
		// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/groupconcat
		case dOracle, dSnowflake, dRedshift, dClickHouse:
			a.separator = stringLiteralOf("")
		// PostgreSQL and SQL Server require the delimiter.
		// https://www.postgresql.org/docs/current/functions-aggregate.html
		// https://learn.microsoft.com/en-us/sql/t-sql/functions/string-agg-transact-sql
		default:
			return a, "supply the required separator argument"
		}
	}
	// SQL Server's N prefix marks Unicode text. The decoded literal already
	// holds those characters, including when the target has no N prefix.
	// https://learn.microsoft.com/en-us/sql/t-sql/data-types/constants-transact-sql
	if from == dSQLServer {
		for _, arg := range args {
			if l, ok := arg.(*ast.LiteralValue); ok && strings.EqualFold(l.DialectExtras().Prefix, "N") {
				l.EnsureExtras().Prefix = ""
			}
		}
	}
	return a, ""
}

func (a textAggregate) write(f *ast.FunctionCall, from, to keywords.SQLDialect) (ast.Expression, *UnsupportedConstructError) {
	name := strings.ToUpper(f.Name)
	refuse := func(what, hint string) (ast.Expression, *UnsupportedConstructError) {
		return nil, &UnsupportedConstructError{Construct: name + "()" + what, Pos: f.Pos, Target: to, Hint: hint}
	}
	if a.overflow == "ON OVERFLOW TRUNCATE" {
		return refuse(" "+a.overflow, "implement the length limit, filler and count explicitly")
	}
	sep, literal := stringLiteral(a.separator)
	l, _ := a.separator.(*ast.LiteralValue)
	param := l != nil && l.Type == "placeholder"
	// MySQL SEPARATOR and the warehouse delimiters must be constants.
	// BigQuery also accepts a query parameter.
	// https://dev.mysql.com/doc/refman/8.4/en/aggregate-functions.html#function_group-concat
	// https://mariadb.com/docs/server/reference/sql-functions/aggregate-functions/group_concat
	// https://cloud.google.com/bigquery/docs/reference/standard-sql/aggregate_functions#string_agg
	// https://docs.snowflake.com/en/sql-reference/functions/listagg
	// https://docs.aws.amazon.com/redshift/latest/dg/r_LISTAGG.html
	// https://clickhouse.com/docs/sql-reference/functions/splitting-merging-functions#arrayStringConcat
	if !literal && (mysqlFamily(to) || to == dBigQuery && !param || to == dSnowflake || to == dRedshift || to == dClickHouse) {
		return refuse(" with a nonliteral separator", "use a string literal as the separator")
	}
	// SQL Server accepts a constant separator or a variable.
	// https://learn.microsoft.com/en-us/sql/t-sql/functions/string-agg-transact-sql
	if to == dSQLServer && !literal && !param && (l == nil || l.Type != "null") {
		return refuse(" with a varying separator", "use a constant separator")
	}
	// ClickHouse groupArray cannot order its input.
	// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/grouparray
	if to == dClickHouse && a.over != nil && len(a.over.OrderBy) > 0 {
		return refuse(" OVER with ORDER BY", "use an unordered partition or sort the collected array explicitly")
	}
	if to == dClickHouse && len(a.order) > 0 {
		if len(f.WithinGroup) > 0 {
			return refuse(" WITHIN GROUP", "order the values explicitly in an array before joining them")
		}
		return nil, &UnsupportedConstructError{Construct: "ORDER BY inside " + name + "()", Pos: f.Pos, Target: to, Hint: "order the values explicitly in an array before joining them"}
	}
	// SQL Server lacks DISTINCT. SQLite accepts DISTINCT only on the
	// single-argument form, whose separator is a comma.
	// https://learn.microsoft.com/en-us/sql/t-sql/functions/string-agg-transact-sql
	// https://www.sqlite.org/lang_aggfunc.html
	if a.distinct && to == dSQLServer {
		return refuse(" with DISTINCT", "aggregate a SELECT DISTINCT subquery")
	}
	if a.distinct && to == dSQLite && (!literal || sep != ",") {
		return refuse(" with DISTINCT and a custom separator", "deduplicate the input first or use the default comma")
	}
	if a.over != nil {
		if why := a.window(to); why != "" {
			return refuse(" OVER", why)
		}
	}
	// FILTER excludes rows. A NULL measure has the same effect on engines
	// without FILTER. The separator must stay outside the CASE.
	// https://www.postgresql.org/docs/current/sql-expressions.html#SYNTAX-AGGREGATES
	// https://www.sqlite.org/lang_aggfunc.html
	original := a.value
	if a.filter != nil && to != dPostgres && to != dSQLite {
		a.value = caseWhen(a.filter, a.value, nil)
		a.filter = nil
	}
	// Oracle has no non-NULL empty string.
	// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Nulls.html
	if from == dOracle && isString(original, "") {
		a.value = &ast.LiteralValue{Type: "null"}
	}
	if to == dOracle && (from == dSnowflake || from == dRedshift || isString(original, "")) {
		return refuse(" with an empty string result", "choose a nonempty replacement for the empty string in Oracle")
	}
	if out := a.distinctArray(f, from, to); out != nil {
		return a.emptyGroup(f, out, from, to)
	}
	if !a.prepareMeasure(original, to) {
		return refuse(" with DISTINCT and ORDER BY", "order by the expression being aggregated and compute any volatile inputs in a subquery")
	}
	// Redshift skips empty strings as well as NULLs. With no delimiter
	// they contribute nothing and COALESCE already handles an empty group.
	// DISTINCT compares values without trailing spaces but keeps the first
	// spelling, so trimming each input would change the returned text.
	// https://docs.aws.amazon.com/redshift/latest/dg/r_LISTAGG.html
	if from == dRedshift {
		if a.distinct && !isStringLiteral(original) {
			return refuse(" with DISTINCT", "deduplicate by the value without trailing spaces and keep its first spelling in a subquery")
		}
		if !literal {
			return refuse(" with a nonliteral separator", "use a literal delimiter for LISTAGG")
		}
		if sep != "" && !nonEmptyString(original) {
			if !a.skipEmptyValues(to) {
				return refuse(" with a nonrepeatable input", "compute the value once before excluding empty strings")
			}
		}
	}

	out := a.targetCall(f, from, to, l)
	if to == dRedshift && (from != dOracle || a.distinct) && !nonEmptyString(a.value) {
		if a.distinct && strings.Trim(sep, " ") == "" {
			return refuse(" with DISTINCT", "use a delimiter containing a non-space character to preserve trailing spaces in distinct values")
		}
		out = redshiftValues(out, sep)
	}
	return a.emptyGroup(f, out, from, to)
}

// distinctArray sorts the distinct values of an expression that may not be
// text before they become text: PostgreSQL wants the sort key of a DISTINCT
// STRING_AGG to be its argument, and as text 10 comes before 2.
// https://www.postgresql.org/docs/current/functions-array.html
func (a textAggregate) distinctArray(f *ast.FunctionCall, from, to keywords.SQLDialect) *ast.FunctionCall {
	if !a.distinct || to != dPostgres || from == dOracle || from == dRedshift || a.over != nil || len(a.order) != 1 ||
		textMeasure(a.value) || !sameMeasure(a.order[0].Expression, a.value) || !repeatableCondition(a.value) {
		return nil
	}
	tested, ok := cloneExpression(a.value)
	if !ok {
		return nil
	}
	kept := opExpr(rules.IsNullOperand(tested), "IS NULL", &ast.LiteralValue{Type: "null"})
	kept.Not = true
	if a.filter != nil {
		kept = opExpr(operandOf(a.filter), "AND", kept)
	}
	list := &ast.FunctionCall{Name: "ARRAY_AGG", Arguments: []ast.Expression{a.value}, Distinct: true, OrderBy: a.order, Filter: kept, Pos: f.Pos}
	return call("ARRAY_TO_STRING", list, a.separator)
}

// prepareMeasure keeps a DISTINCT sort key identical to the value after
// a cast or a FILTER rewrite.
func (a *textAggregate) prepareMeasure(original ast.Expression, to keywords.SQLDialect) bool {
	// PostgreSQL takes text. MySQL converts its input to a string itself.
	// https://www.postgresql.org/docs/current/functions-aggregate.html
	// https://dev.mysql.com/doc/refman/8.4/en/aggregate-functions.html#function_group-concat
	if to == dPostgres && !textMeasure(a.value) {
		a.value = &ast.CastExpression{Expr: a.value, Type: "TEXT"}
	}
	// PostgreSQL requires each DISTINCT sort key to be an argument.
	// BigQuery and Snowflake require the measure itself.
	// https://www.postgresql.org/docs/current/sql-expressions.html#SYNTAX-AGGREGATES
	// https://cloud.google.com/bigquery/docs/reference/standard-sql/aggregate-function-calls
	// https://docs.snowflake.com/en/sql-reference/functions/listagg
	if a.distinct && (to == dPostgres || to == dBigQuery || to == dSnowflake) {
		for i, key := range a.order {
			if to == dPostgres && sameMeasure(key.Expression, a.separator) {
				continue
			}
			if !sameMeasure(key.Expression, original) && !sameMeasure(key.Expression, a.value) {
				return false
			}
			if a.value != original {
				keyValue, ok := cloneExpression(a.value)
				if !ok || !repeatableCondition(a.value) {
					return false
				}
				a.order[i].Expression = keyValue
			}
		}
	}

	return true
}

func (a textAggregate) targetCall(f *ast.FunctionCall, from, to keywords.SQLDialect, literal *ast.LiteralValue) *ast.FunctionCall {
	out := &ast.FunctionCall{Arguments: []ast.Expression{a.value, a.separator}, Distinct: a.distinct, Over: a.over, Filter: a.filter, Pos: f.Pos}
	switch to {
	case dPostgres, dBigQuery:
		out.Name, out.OrderBy = "STRING_AGG", a.order
	case dMySQL, dMariaDB:
		out.Name, out.OrderBy = "GROUP_CONCAT", a.order
		out.Arguments = out.Arguments[:1]
		// MySQL compares the whole tuple for DISTINCT. Two different
		// tuples can produce the same concatenated text.
		// https://dev.mysql.com/doc/refman/8.4/en/aggregate-functions.html#function_group-concat
		if mysqlFamily(from) && a.distinct && len(f.Arguments) > 1 {
			out.Arguments = f.Arguments
		}
		out.EnsureExtras().Separator = literal
	case dSQLite:
		out.Name, out.OrderBy = "GROUP_CONCAT", a.order
		if a.distinct {
			out.Arguments = out.Arguments[:1]
		}
	case dSQLServer:
		out.Name, out.WithinGroup = "STRING_AGG", a.order
	case dOracle, dSnowflake, dRedshift:
		out.Name, out.WithinGroup = "LISTAGG", a.order
	case dClickHouse:
		// Both array aggregates discard NULL values.
		// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/grouparray
		// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/groupuniqarray
		out.Name = "groupArray"
		if a.distinct {
			out.Name = "groupUniqArray"
		}
		out.Distinct = false
		out.Arguments = out.Arguments[:1]
		out = call("arrayStringConcat", out, a.separator)
	}
	return out
}

// Redshift ignores empty values. A length test preserves strings of spaces
// on engines where a comparison with an empty string can ignore padding.
// https://docs.aws.amazon.com/redshift/latest/dg/r_LISTAGG.html
// https://learn.microsoft.com/en-us/sql/t-sql/functions/datalength-transact-sql
// https://dev.mysql.com/doc/refman/8.4/en/string-functions.html#function_length
// https://mariadb.com/docs/server/reference/sql-functions/string-functions/length
func (a *textAggregate) skipEmptyValues(to keywords.SQLDialect) bool {
	if !mysqlFamily(to) && to != dSQLServer {
		a.value = call("NULLIF", a.value, stringLiteralOf(""))
		return true
	}
	if !repeatable(a.value) {
		return false
	}
	length := "LENGTH"
	if to == dSQLServer {
		length = "DATALENGTH"
	}
	test := &ast.BinaryExpression{Left: call(length, cloneExpr(a.value)), Operator: ">", Right: intLiteral("0")}
	a.value = caseWhen(test, a.value, nil)
	return true
}

// Redshift skips empty strings. Prefixing every value with the delimiter
// preserves them, then SUBSTRING removes just the first delimiter. DISTINCT
// ignores trailing spaces, so append the delimiter instead and remove it
// from the other end. NULL propagates through the concatenation.
// https://docs.aws.amazon.com/redshift/latest/dg/r_LISTAGG.html
// https://docs.aws.amazon.com/redshift/latest/dg/r_SUBSTRING.html
// https://docs.aws.amazon.com/redshift/latest/dg/r_REVERSE.html
// https://docs.aws.amazon.com/redshift/latest/dg/r_Character_types.html
func redshiftValues(out *ast.FunctionCall, sep string) *ast.FunctionCall {
	if sep == "" {
		return out
	}
	x, s := out.Arguments[0], out.Arguments[1]
	if out.Distinct {
		x, s = s, x
	}
	out.Arguments[0] = &ast.BinaryExpression{Left: operandOf(s), Operator: "||", Right: operandOf(x)}
	out.Arguments[1] = stringLiteralOf("")
	distinct := out.Distinct
	if distinct {
		out = call("REVERSE", out)
	}
	out = call("SUBSTRING", out, intLiteral(strconv.Itoa(utf8.RuneCountInString(sep)+1)), intLiteral("65535"))
	if distinct {
		out = call("REVERSE", out)
	}
	return out
}

func sameMeasure(x, y ast.Expression) bool {
	s := exprText(x)
	return s != "" && s == exprText(y)
}

func textMeasure(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.ParenthesizedExpression:
		return textMeasure(x.Expr)
	case *ast.BinaryExpression:
		return x.Operator == "||"
	case *ast.FunctionCall:
		if x.NameQuote != 0 {
			return false
		}
		switch strings.ToUpper(x.Name) {
		case "SUBSTR", "TO_CHAR", "INITCAP", "LPAD", "RPAD", "REGEXP_REPLACE", "TRANSLATE":
			return true
		}
	}
	return isStringLiteral(e) || isStringTyped(e)
}

// window keeps the ordering of the values separate from the window frame.
func (a *textAggregate) window(to keywords.SQLDialect) string {
	w := a.over
	switch to {
	// These aggregates cannot be used as window functions.
	// https://dev.mysql.com/doc/refman/8.4/en/window-function-restrictions.html
	// https://mariadb.com/docs/server/reference/sql-functions/special-functions/window-functions/aggregate-functions-as-window-functions
	// https://learn.microsoft.com/en-us/sql/t-sql/functions/string-agg-transact-sql
	case dSQLServer, dMySQL, dMariaDB:
		return "aggregate by the partition keys in a subquery and join it back"
	// Analytic LISTAGG allows only partitioning inside OVER.
	// https://docs.oracle.com/en/database/oracle/oracle-database/26/sqlrf/LISTAGG.html
	// https://docs.snowflake.com/en/sql-reference/functions/listagg
	// https://docs.aws.amazon.com/redshift/latest/dg/r_WF_LISTAGG.html
	case dOracle, dSnowflake, dRedshift:
		if len(w.OrderBy) > 0 || w.FrameClause != nil || w.Name != "" || w.BaseWindow != "" {
			return "use a partition without window ordering or a frame for LISTAGG"
		}
	// A window aggregate cannot take DISTINCT or an internal ORDER BY.
	// Moving WITHIN GROUP into OVER requires the whole partition as the
	// frame. The default frame would give a running concatenation.
	// https://www.postgresql.org/docs/current/sql-expressions.html#SYNTAX-WINDOW-FUNCTIONS
	// https://www.sqlite.org/windowfunctions.html
	// https://cloud.google.com/bigquery/docs/reference/standard-sql/aggregate_functions#string_agg
	case dPostgres, dSQLite, dBigQuery:
		if a.distinct {
			return "deduplicate the input before applying the window function"
		}
		if len(a.order) > 0 {
			if len(w.OrderBy) > 0 || w.FrameClause != nil || w.Name != "" || w.BaseWindow != "" {
				return "separate the aggregate ordering from the window ordering in a subquery"
			}
			w.OrderBy, a.order = a.order, nil
			w.FrameClause = &ast.WindowFrame{Type: "ROWS", Start: ast.WindowFrameBound{Type: "UNBOUNDED PRECEDING"}, End: &ast.WindowFrameBound{Type: "UNBOUNDED FOLLOWING"}}
		}
	}
	return ""
}

// emptyGroup distinguishes a group without any values from a group whose
// values concatenate to the empty string.
// https://docs.snowflake.com/en/sql-reference/functions/listagg
// https://docs.aws.amazon.com/redshift/latest/dg/r_LISTAGG.html
// https://www.postgresql.org/docs/current/functions-aggregate.html
// https://clickhouse.com/docs/sql-reference/functions/splitting-merging-functions#arrayStringConcat
func (a textAggregate) emptyGroup(f, out *ast.FunctionCall, from, to keywords.SQLDialect) (ast.Expression, *UnsupportedConstructError) {
	sourceEmpty := from == dSnowflake || from == dRedshift
	targetEmpty := to == dSnowflake || to == dRedshift || to == dClickHouse
	empty := stringLiteralOf("")
	// Treat an empty Redshift group as an empty string on input. On
	// output, guard both NULL and the empty string explicitly.
	if sourceEmpty && (!targetEmpty || to == dRedshift) {
		return call("COALESCE", out, empty), nil
	}
	if sourceEmpty || !targetEmpty {
		return out, nil
	}
	if (from == dOracle || nonEmptyString(a.value)) && to != dRedshift {
		return call("NULLIF", out, empty), nil
	}
	// COUNT tests whether a value survived FILTER. NULLIF would also lose
	// a real empty string. The count must see exactly the same partition.
	count := call("COUNT", a.value)
	count.Over = a.over
	copyOf, ok := cloneExpression(count)
	if !ok || !repeatableCondition(count) {
		return nil, &UnsupportedConstructError{Construct: strings.ToUpper(f.Name) + "() with a nonrepeatable input", Pos: f.Pos, Target: to, Hint: "compute the value and partition keys once in a subquery before counting non-NULL values"}
	}
	if to == dRedshift && isString(a.separator, "") {
		out = call("COALESCE", out, empty)
	}
	zero := &ast.BinaryExpression{Left: copyOf, Operator: "=", Right: intLiteral("0")}
	return caseWhen(zero, &ast.LiteralValue{Type: "null"}, out), nil
}
