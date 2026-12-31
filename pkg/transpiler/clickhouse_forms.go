// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// The alias walk already visits each SELECT and each call. Share only
// the source line offsets across statements. A rejected lambda must not
// be diagnosed again by the operator pass, which stops at the first one.
func (r *aliasResolver) translateForms(stmt ast.Statement, sql string, words wordSet, i int, refused *refusals) error {
	*r = aliasResolver{to: refused.to, sql: sql, lines: r.lines,
		forms: words.has(wordClickHouse) || strings.IndexByte(sql, '(') >= 0 || strings.IndexByte(sql, '>') >= 0}
	err := r.resolveClickHouseAliases(stmt)
	for _, e := range r.found {
		refused.add(i, e)
	}
	return err
}

func (r *aliasResolver) refuseForm(name string, pos models.Location, hint string) {
	r.found = append(r.found, &UnsupportedConstructError{Construct: "ClickHouse " + name, Pos: pos, Target: r.to, Hint: hint})
}

// selectForms shares the inner-first walk that resolves ClickHouse aliases.
func (r *aliasResolver) selectForms(s *ast.SelectStatement) {
	for _, c := range s.Columns {
		if a, ok := c.(*ast.AliasedExpression); ok && a != nil && writtenBare(a.AliasQuote) && r.columnWord(a.Alias) {
			a.AliasQuote = ast.QuotedName(identifierDelimiter(r.to))
		}
	}
	r.settings(&s.Settings)
	// These clauses also change the rows for targets without a hazard table.
	// https://clickhouse.com/docs/sql-reference/statements/select/sample
	// https://clickhouse.com/docs/sql-reference/statements/select/group-by#with-totals-modifier
	if s.Sample != nil && !hazardKnown(r.to) {
		r.refuseForm("SAMPLE", s.Pos, "choose a sampling rule for the target")
	}
	if s.Extras != nil && s.Extras.GroupByModifiers.WithTotals && !groupingKnown(r.to) {
		r.refuseForm("GROUP BY ... WITH TOTALS", s.Pos, "compute the total separately")
	}
	// FORMAT selects an output encoding. Null discards the entire result.
	// https://clickhouse.com/docs/sql-reference/statements/select/format
	// https://clickhouse.com/docs/interfaces/formats/Null
	if x := s.Extras; x != nil && x.OutputFormat != "" {
		if strings.EqualFold(x.OutputFormat, "Null") {
			r.refuseForm("FORMAT Null", s.Pos, "discard the result in the client")
		}
		x.OutputFormat = ""
	}
}

// These settings control resources, scheduling, caching or logging. Other
// settings can change the rows, including timeout_overflow_mode = 'break'.
// https://clickhouse.com/docs/operations/settings/settings
// https://clickhouse.com/docs/operations/settings/query-complexity
// https://clickhouse.com/docs/optimize/asynchronous-inserts
func (r *aliasResolver) settings(list *[]ast.QuerySetting) {
	for _, setting := range *list {
		switch setting.Name {
		case "max_threads", "max_block_size", "max_memory_usage", "max_execution_time",
			"max_bytes_before_external_group_by", "max_bytes_before_external_sort",
			"use_uncompressed_cache", "optimize_read_in_order", "async_insert", "wait_for_async_insert",
			"log_queries", "log_comment", "readonly", "priority", "queue_max_wait_ms":
		default:
			r.refuseForm("setting "+setting.Name, setting.Pos, "check the setting's effect on the result before removing it")
		}
	}
	*list = nil
}

// Expand select-list aliases first so that each copy of a scalar counts
// as a use. Resolve names before moving any join into another SELECT.
// https://clickhouse.com/docs/sql-reference/statements/select/with
// https://clickhouse.com/docs/sql-reference/syntax#expression-aliases
func (r *aliasResolver) afterAliases(s *ast.SelectStatement) error {
	if s.With != nil {
		for _, cte := range s.With.CTEs {
			if cte.ScalarExpr != nil {
				if err := r.scalarWith(s); err != nil {
					return err
				}
				break
			}
		}
	}
	for i := range s.Joins {
		if j := &s.Joins[i]; j.Global || j.Strictness != "" {
			r.clickHouseJoins(s)
			break
		}
	}
	return nil
}

func (r *aliasResolver) scalarWith(s *ast.SelectStatement) error {
	aliases := chAliases{s: s, to: r.to, byName: map[string]*ast.AliasedExpression{},
		templates: map[string]ast.Expression{}, expanded: map[string]bool{},
		sizes: map[string]int{}, volatile: map[string]bool{}}
	before := len(r.found)
	keep := s.With.CTEs[:0]
	for _, cte := range s.With.CTEs {
		if cte.ScalarExpr == nil {
			keep = append(keep, cte)
			continue
		}
		name := cte.Name
		switch {
		case aliases.byName[name] != nil || isSelectAlias(s, name):
			r.refuseForm("WITH expression AS "+name, cte.Pos, "give each scalar and select-list alias its own name")
		case !scalarValue(cte.ScalarExpr):
			r.refuseForm("WITH expression AS "+name, cte.Pos, "use a single value or a scalar aggregate with a known result on empty input")
		default:
			aliases.byName[name] = &ast.AliasedExpression{Alias: name, Expr: cte.ScalarExpr}
		}
	}
	s.With.CTEs = keep
	if len(keep) == 0 {
		s.With = nil
	}
	for _, a := range aliases.byName {
		walkExpr(reflect.ValueOf(&a.Expr).Elem(), func(_ any, _ reflect.Value, id *ast.Identifier) bool {
			if id.Table == "" && isSelectAlias(s, id.Name) {
				r.refuseForm("WITH expression AS "+a.Alias, id.Pos, "write the select-list expression in the scalar definition")
			}
			if name, ok := aliases.ref(id, a.Alias); ok && (scalarColumnPossible(s, name) || !repeatableScalar(aliases.byName[name].Expr)) {
				r.refuseForm("WITH expression AS "+name, id.Pos, "use an unambiguous repeatable value in another scalar expression")
			}
			return false
		})
	}
	if before != len(r.found) {
		return nil
	}
	// Use the same dependency, cycle and expansion limits as select aliases.
	// Each copy is independent because later passes mutate expressions.
	used := map[string]bool{}
	var failure error
	replace := func(parent any, slot reflect.Value, id *ast.Identifier) bool {
		name, ok := aliases.ref(id, "")
		if !ok || failure != nil {
			return false
		}
		expr, err := aliases.template(name, nil)
		if err != nil {
			failure = err
			return false
		}
		switch {
		case !used[name] && scalarColumnPossible(s, name):
			r.refuseForm("WITH expression AS "+name, id.Pos, "list the input columns in a derived table so the scalar cannot hide a column")
		case used[name] && !repeatableScalar(expr):
			r.refuseForm("WITH expression AS "+name, id.Pos, "evaluate the expression once in a derived table")
		case aliases.copied+aliases.sizes[name] > maxAliasNodes:
			failure = aliases.refuseAt(sizeConstruct(name), sizeWhy, aliasSubqueryHint, id)
			return false
		default:
			aliases.copied += aliases.sizes[name]
			used[name] = true
			return setSlot(slot, groupUnder(parent, aliases.copyOf(name)))
		}
		return false
	}
	for i, c := range s.Columns {
		slot := reflect.ValueOf(&s.Columns[i]).Elem()
		if id, ok := c.(*ast.Identifier); ok {
			if replace(nil, slot, id) {
				s.Columns[i] = &ast.AliasedExpression{Expr: s.Columns[i], Alias: id.Name}
			}
		} else {
			walkExpr(slot, replace)
		}
	}
	if x := s.Extras; x != nil {
		walkExpr(reflect.ValueOf(&x.LimitExpr).Elem(), replace)
		walkExpr(reflect.ValueOf(&x.OffsetExpr).Elem(), replace)
	}
	walkExpr(reflect.ValueOf(&s.Where).Elem(), replace)
	for i := range s.Joins {
		walkExpr(reflect.ValueOf(&s.Joins[i].Condition).Elem(), replace)
	}
	walkExpr(reflect.ValueOf(&s.Having).Elem(), replace)
	walkExpr(reflect.ValueOf(&s.Qualify).Elem(), replace)
	walkExpr(reflect.ValueOf(&s.Windows).Elem(), replace)
	for i := range s.OrderBy {
		key := &s.OrderBy[i].Expression
		if id, ok := (*key).(*ast.Identifier); ok && id.Table == "" && isSelectAlias(s, id.Name) {
			continue
		}
		original := *key
		walkExpr(reflect.ValueOf(key).Elem(), replace)
		if id, ok := original.(*ast.Identifier); ok && *key != original && constantGroupKey(*key, r.to) {
			r.refuseForm("WITH expression AS "+id.Name+" in ORDER BY", id.Pos, "drop the constant sort key")
		}
	}
	walkExpr(reflect.ValueOf(s.DistinctOnColumns), replace)
	for i, key := range s.GroupBy {
		walkExpr(reflect.ValueOf(&s.GroupBy[i]).Elem(), replace)
		if id, ok := key.(*ast.Identifier); ok && s.GroupBy[i] != key && constantGroupKey(s.GroupBy[i], r.to) {
			r.refuseForm("WITH expression AS "+id.Name+" in GROUP BY", id.Pos, aliasConstantHint)
		}
	}
	return failure
}

// A plain aggregate over one table can be repeated when every operand
// and filter is repeatable. A table function can read different rows.
func repeatableScalar(e ast.Expression) bool {
	q, ok := withoutParens(e).(*ast.SubqueryExpression)
	if !ok {
		return repeatable(e)
	}
	s, ok := q.Subquery.(*ast.SelectStatement)
	if !ok || len(s.Columns) != 1 || s.With != nil || len(s.From) > 1 || len(s.Joins) > 0 ||
		s.ArrayJoin != nil || s.Sample != nil || s.PrewhereClause != nil || len(s.OrderBy) > 0 ||
		s.Where != nil && !repeatable(s.Where) {
		return false
	}
	if len(s.From) == 1 {
		t := &s.From[0]
		if t.Name == "" || t.TableFunc != nil || t.Modifiers != nil {
			return false
		}
	}
	c, _, _ := unalias(s.Columns[0])
	return repeatable(c)
}

// An unqualified name can bind to an input column. A base table or a
// wildcard does not tell us which columns exist without a catalog.
// https://clickhouse.com/docs/sql-reference/statements/select/with#common-scalar-expressions
func scalarColumnPossible(s *ast.SelectStatement, name string) bool {
	possible := func(t *ast.TableReference) bool {
		q := t.Subquery
		if q == nil && s.With != nil {
			for _, cte := range s.With.CTEs {
				if cte.Name == t.Name {
					if len(cte.Columns) > 0 {
						return slices.Contains(cte.Columns, name)
					}
					q, _ = cte.Statement.(*ast.SelectStatement)
				}
			}
		}
		if q == nil {
			return true
		}
		for _, c := range q.Columns {
			if n := columnNameOf(c); n == "" || n == name {
				return true
			}
		}
		return false
	}
	for i := range s.From {
		if possible(&s.From[i]) {
			return true
		}
	}
	for i := range s.Joins {
		if possible(&s.Joins[i].Right) {
			return true
		}
	}
	return false
}

// An aggregate without grouping produces one row. A correlated COUNT can
// still yield NULL for an unmatched row (see translateEmptyCount). Other
// aggregates can return a type default on empty input instead of NULL.
// https://clickhouse.com/docs/sql-reference/statements/select/group-by
// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/count
// https://clickhouse.com/docs/sql-reference/aggregate-functions/combinators#-ornull
func scalarValue(e ast.Expression) bool {
	valid := true
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.TupleExpression:
			valid = false
		case *ast.FunctionCall:
			// ClickHouse rand returns an unsigned integer. A target's
			// random fraction cannot stand in for it.
			// https://clickhouse.com/docs/sql-reference/functions/random-functions
			if x.NameQuote == 0 && (strings.EqualFold(x.Name, "tuple") || strings.EqualFold(x.Name, "rand") || strings.EqualFold(x.Name, "rand64")) {
				valid = false
			}
		case *ast.SubqueryExpression:
			s, ok := x.Subquery.(*ast.SelectStatement)
			if !ok || len(s.Columns) != 1 || len(s.GroupBy) != 0 || s.Having != nil || s.Qualify != nil || s.HasLimit() || s.HasOffset() || s.Fetch != nil || s.Top != nil {
				valid = false
				return false
			}
			col, _, _ := unalias(s.Columns[0])
			f, ok := withoutParens(col).(*ast.FunctionCall)
			if !ok || f.NameQuote != 0 || f.Over != nil || !isAggregateName(f.Name) || !holdsAggregate(f) {
				valid = false
				return false
			}
			qualified, _ := outerNames(s)
			if qualified || !strings.EqualFold(f.Name, "count") && (len(s.From) != 0 || s.Where != nil) {
				valid = false
			}
		}
		return valid
	})
	return valid
}

// A left semi join keeps a left row once if a match exists. A left anti
// join keeps it once if none exists. Neither projects the matching rows.
// https://clickhouse.com/docs/sql-reference/statements/select/join
// https://www.postgresql.org/docs/current/functions-subquery.html#FUNCTIONS-SUBQUERY-EXISTS
func (r *aliasResolver) clickHouseJoins(s *ast.SelectStatement) {
	// Check all qualifications in the original scope. An EXISTS made for
	// another join would already have hidden its right table.
	var move []int
	for i := range s.Joins {
		j := &s.Joins[i]
		// GLOBAL runs the right side once and sends it to every shard. It
		// does not change the rows of a query on one server.
		// https://clickhouse.com/docs/sql-reference/operators/in#distributed-subqueries
		j.Global = false
		switch j.Strictness {
		case "ANY", "ASOF":
			r.refuseForm(j.Strictness+" JOIN", j.Pos, "specify how to choose the matching row")
		case "SEMI", "ANTI":
			if j.Type != "LEFT" || j.Condition == nil || !canMoveJoin(s, i) {
				r.refuseForm(j.Type+" "+j.Strictness+" JOIN", j.Pos, "use LEFT JOIN with ON, qualify every column and read the right table only in ON")
				continue
			}
			move = append(move, i)
		}
	}
	for _, i := range move {
		j := &s.Joins[i]
		sub := &ast.SelectStatement{Columns: []ast.Expression{intLiteral("1")}, From: []ast.TableReference{j.Right}, Where: j.Condition, Pos: j.Pos}
		var filter ast.Expression = &ast.ExistsExpression{Subquery: sub, Pos: j.Pos}
		if j.Strictness == "ANTI" {
			filter = &ast.UnaryExpression{Operator: ast.Not, Expr: filter}
		}
		if s.Where != nil {
			filter = joinAnd([]ast.Expression{andOperand(s.Where), filter})
		}
		s.Where = filter
	}
	for i := len(move) - 1; i >= 0; i-- {
		k := move[i]
		s.Joins = slices.Delete(s.Joins, k, k+1)
	}
}

// Moving ON to WHERE must neither capture an outer name nor filter rows
// introduced by a later right or full join.
func canMoveJoin(s *ast.SelectStatement, i int) bool {
	j := &s.Joins[i]
	if j.CloseParens != 0 || j.Right.Lateral || j.Right.TableFunc != nil {
		return false
	}
	for k := i + 1; k < len(s.Joins); k++ {
		if s.Joins[k].Type == "RIGHT" || s.Joins[k].Type == "FULL" || s.Joins[k].CloseParens != 0 {
			return false
		}
	}
	right, _ := dmlName(&j.Right)
	if right == "" {
		return false
	}
	for k := range s.From {
		if matchesDMLTable(&s.From[k], right) {
			return false
		}
	}
	for k := range s.Joins {
		if k != i && matchesDMLTable(&s.Joins[k].Right, right) {
			return false
		}
	}
	valid := true
	ast.Inspect(s, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.JoinClause:
			if x == j {
				return false
			}
		case *ast.FunctionCall:
			if strings.EqualFold(x.Name, "count") && len(x.Arguments) == 1 && x.Over == nil && x.Filter == nil {
				if id, ok := x.Arguments[0].(*ast.Identifier); ok && id.Table == "" && id.Name == "*" {
					return false
				}
			}
		case *ast.Identifier:
			if x.Table == "" || matchesDMLTable(&j.Right, x.Table) || !localQualifier(s, x.Table) {
				valid = false
			}
		}
		return valid
	})
	ast.Inspect(j.Condition, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Identifier:
			if x.Table == "" || !localQualifier(s, x.Table) {
				valid = false
			}
		case *ast.SubqueryExpression, *ast.ExistsExpression:
			valid = false
		}
		return valid
	})
	return valid
}

// Both aggregates choose a non-NULL value if possible. An empty input
// without grouping can yield the type default, unlike a target aggregate.
// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/any
// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/anylast
func (r *aliasResolver) clickHouseCall(f *ast.FunctionCall) {
	// translateTextAggregates handles groupConcat(separator)(x) and its aliases.
	// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/groupconcat
	if f.Parameters != nil && builtInTextAggregate(f.Name, dClickHouse) {
		return
	}
	if f.Parameters != nil || clickHouseSpecialAggregate(f.Name) {
		if !quotedDateCall(f, r.sql, &r.lines) {
			r.parametricAggregate(f)
		}
		return
	}
	if !strings.EqualFold(f.Name, "any") && !strings.EqualFold(f.Name, "anyLast") {
		return
	}
	if quotedDateCall(f, r.sql, &r.lines) {
		return
	}
	if !nonemptyGroups(r.scope) || len(f.Arguments) != 1 || !plainClickHouseAggregate(f) {
		r.refuseForm(f.Name+"()", f.Pos, "use a plain aggregate with GROUP BY so each group contains a row")
		return
	}
	// MIN chooses one non-NULL member. MySQL's ANY_VALUE suppresses a
	// grouping check and Snowflake can pick NULL from a mixed group.
	// https://dev.mysql.com/doc/refman/8.4/en/miscellaneous-functions.html#function_any-value
	// https://docs.snowflake.com/en/sql-reference/functions/any_value
	// https://www.postgresql.org/docs/15/functions-aggregate.html
	// https://mariadb.com/docs/server/reference/sql-functions/aggregate-functions/min
	// https://www.sqlite.org/lang_aggfunc.html#min
	// https://learn.microsoft.com/en-us/sql/t-sql/functions/min-transact-sql
	f.Name = "MIN"
	switch r.to {
	case dBigQuery, dOracle, dRedshift:
		// These targets have the arbitrary-value aggregate.
		// https://cloud.google.com/bigquery/docs/reference/standard-sql/aggregate_functions#any_value
		// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/ANY_VALUE.html
		// https://docs.aws.amazon.com/redshift/latest/dg/r_ANY_VALUE.html
		f.Name = "ANY_VALUE"
	case dSnowflake, dMySQL:
		if neverNull(f.Arguments[0], false) {
			f.Name = "ANY_VALUE"
		}
	}
}

func plainClickHouseAggregate(f *ast.FunctionCall) bool {
	return f.Over == nil && !f.Distinct && f.Filter == nil && f.NullTreatment == "" && len(f.OrderBy) == 0 && len(f.WithinGroup) == 0 && f.Extras == nil
}

// A grand total can include an empty grouping set.
// https://clickhouse.com/docs/sql-reference/statements/select/group-by#rollup-modifier
func nonemptyGroups(s *ast.SelectStatement) bool {
	if s == nil || s.Extras != nil && !s.Extras.GroupByModifiers.IsZero() {
		return false
	}
	for _, key := range s.GroupBy {
		switch key.(type) {
		case *ast.RollupExpression, *ast.CubeExpression, *ast.GroupingSetsExpression, *ast.TupleExpression:
		default:
			return true
		}
	}
	return false
}

func (r *aliasResolver) formNode(v reflect.Value, t reflect.Type) {
	switch t {
	case binaryType:
		// Lambda argument binding and array functions differ across engines.
		// https://clickhouse.com/docs/sql-reference/functions/overview#higher-order-functions
		if b := addr[ast.BinaryExpression](v); b != nil && b.Lambda {
			r.lambda = true
			r.refuseForm("lambda ->", b.Pos, "rewrite the higher-order function for the target")
			if r.to != dSnowflake && r.to != dGeneric {
				r.found[len(r.found)-1].Reason = "the lambda operator -> has no equivalent in " + string(r.to)
			}
		}
	case reflect.TypeFor[ast.InExpression]():
		// See the note on GLOBAL in clickHouseJoins.
		if in := addr[ast.InExpression](v); in != nil {
			in.Global = false
		}
	case tableRefType:
		// FINAL merges versions and SAMPLE selects a subset of rows.
		// https://clickhouse.com/docs/sql-reference/statements/select/from#final-modifier
		// https://clickhouse.com/docs/sql-reference/statements/select/sample
		if table := addr[ast.TableReference](v); table != nil && r.scope != nil {
			if table.Final && !hazardKnown(r.to) {
				r.refuseForm("FINAL", r.scope.Pos, "merge the table versions before reading them")
			}
			if table.Modifiers != nil && table.Modifiers.Sample != nil {
				r.refuseForm("SAMPLE", r.scope.Pos, "choose a sampling rule for the target")
			}
		}
	case orderByType:
		// WITH FILL adds rows for gaps in the sort key.
		// https://clickhouse.com/docs/sql-reference/statements/select/order-by#order-by-expr-with-fill-modifier
		if !hazardKnown(r.to) && r.scope != nil {
			if o := addr[ast.OrderByExpression](v); o != nil && o.WithFill != nil {
				r.refuseForm("ORDER BY .. WITH FILL", r.scope.Pos, "generate the missing keys before ordering")
			}
		}
	case funcCallType:
		if f := addr[ast.FunctionCall](v); f != nil && f.NameQuote == 0 {
			r.clickHouseCall(f)
		}
	case insertType:
		if ins := addr[ast.InsertStatement](v); ins != nil && ins.Extras != nil {
			r.settings(&ins.Extras.Settings)
		}
	}
}

// ClickHouse accepts DDL words as column names. The target parser can
// reject them even when the engine does not reserve them. quoteTargetWords
// has a smaller list and runs for only some targets. Mark the column part
// before copying aliases and sort keys, preserving the source spelling.
// https://clickhouse.com/docs/sql-reference/syntax#identifiers
// https://www.postgresql.org/docs/current/sql-keywords-appendix.html
// https://dev.mysql.com/doc/refman/8.4/en/keywords.html
// https://mariadb.com/docs/server/reference/sql-structure/sql-language-structure/reserved-words
// https://www.sqlite.org/lang_keywords.html
// https://learn.microsoft.com/en-us/sql/t-sql/language-elements/reserved-keywords-transact-sql
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Oracle-SQL-Reserved-Words.html
// https://docs.snowflake.com/en/sql-reference/reserved-keywords
// https://cloud.google.com/bigquery/docs/reference/standard-sql/lexical#reserved_keywords
// https://docs.aws.amazon.com/redshift/latest/dg/r_pg_keywords.html
func (r *aliasResolver) quoteColumn(id *ast.Identifier) {
	if id == nil || id.Pseudo != 0 || id.Quoted || id.Quotes.Part(0) || len(id.Name) < 2 ||
		id.Name == "CURRENT_DATE" && id.Pos.IsZero() || // written for today()
		id.Table == "" && strings.EqualFold(id.Name, "ALL") { // ORDER BY ALL
		return
	}
	if r.columnWord(id.Name) {
		id.Quotes = id.Quotes.WithBareHash(false).WithPart(0).WithStyle(identifierDelimiter(r.to))
	}
}

// These words can start an expression in parser.isNonReservedWord.
func (r *aliasResolver) columnWord(name string) bool {
	if len(name) < 2 {
		return false
	}
	if namequote.EngineOf(r.to).NeedsDelimiters(name) {
		return true
	}
	switch name[0] | 0x20 {
	case 't', 'i', 'v', 'k', 'c', 'd', 'p', 'r':
	default:
		return false
	}
	var up [9]byte
	if len(name) > len(up) {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		up[i] = c
	}
	switch string(up[:len(name)]) {
	case "TABLE", "INDEX", "VIEW", "KEY", "COLUMN", "DATABASE", "PARTITION", "ROWS", "DEFAULT", "TABLES", "DATABASES":
		return true
	}
	return false
}

// The array, approximate quantile and event sequence aggregates require
// more than a change of name even in their single argument list forms.
// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/groupuniqarray
// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/quantile
// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/topk
// https://clickhouse.com/docs/sql-reference/aggregate-functions/parametric-functions
func clickHouseSpecialAggregate(name string) bool {
	return strings.EqualFold(name, "groupUniqArray") || strings.EqualFold(name, "quantile") ||
		strings.EqualFold(name, "quantileExactInclusive") || strings.EqualFold(name, "topK") ||
		strings.EqualFold(name, "windowFunnel") || strings.EqualFold(name, "sequenceMatch")
}

// The inclusive quantile interpolates at 1 + p * (N - 1) over non-NULL
// values. These targets implement that rule as an ordered-set aggregate.
// Without groups an empty input gives NaN in ClickHouse and NULL in them.
// https://clickhouse.com/docs/sql-reference/aggregate-functions/reference/quantileexact#quantileexactinclusive
// https://www.postgresql.org/docs/current/functions-aggregate.html#FUNCTIONS-ORDEREDSET-TABLE
// https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/PERCENTILE_CONT.html
// https://docs.snowflake.com/en/sql-reference/functions/percentile_cont
// https://docs.aws.amazon.com/redshift/latest/dg/r_PERCENTILE_CONT.html
func (r *aliasResolver) parametricAggregate(f *ast.FunctionCall) {
	switch r.to {
	case dPostgres, dOracle, dSnowflake, dRedshift:
		if strings.EqualFold(f.Name, "quantileExactInclusive") && len(f.Parameters) == 1 && len(f.Arguments) == 1 && plainClickHouseAggregate(f) && percentileLevel(f.Parameters[0]) && nonemptyGroups(r.scope) {
			f.Name = "PERCENTILE_CONT"
			f.WithinGroup = []ast.OrderByExpression{{Expression: f.Arguments[0], Ascending: true}}
			f.Arguments, f.Parameters = f.Parameters, nil
			return
		}
	}
	name := f.Name + "()"
	if f.Parameters != nil {
		name = f.Name + "(...)(...)"
	}
	r.refuseForm(name, f.Pos, "choose a target aggregate with matching parameters and result semantics")
}

// Snowflake requires a constant percentile between zero and one.
// https://docs.snowflake.com/en/sql-reference/functions/percentile_cont
func percentileLevel(e ast.Expression) bool {
	lit, ok := withoutParens(e).(*ast.LiteralValue)
	if !ok || !numberExpression(lit) {
		return false
	}
	p, err := strconv.ParseFloat(fmt.Sprint(lit.Value), 64)
	return err == nil && p >= 0 && p <= 1
}

// SQL Server's missing-function table also lists several of these calls.
// The source check already reports the offending parameter list or lambda.
func clickHouseCallRefused(f *ast.FunctionCall) bool {
	if f.Parameters != nil || clickHouseSpecialAggregate(f.Name) || strings.EqualFold(f.Name, "anyLast") {
		return true
	}
	for _, arg := range f.Arguments {
		if b, ok := arg.(*ast.BinaryExpression); ok && b.Lambda {
			return true
		}
	}
	return false
}
