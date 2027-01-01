// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"reflect"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// These four engines filter window results before DISTINCT, ORDER BY and LIMIT.
// https://docs.snowflake.com/en/sql-reference/constructs/qualify
// https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/query-syntax#qualify_clause
// https://docs.aws.amazon.com/redshift/latest/dg/r_QUALIFY_clause.html
// https://clickhouse.com/docs/reference/statements/select/qualify
func lowerQualify(from, to keywords.SQLDialect) bool {
	switch from {
	case dSnowflake, dBigQuery, dRedshift, dClickHouse:
		switch to {
		case dPostgres, dMySQL, dMariaDB, dSQLite, dSQLServer, dOracle:
			return true
		}
	}
	return false
}

// Each query owns its filter, including a query inside a set operand or CTE.
func translateQualify(stmt ast.Statement, from, to keywords.SQLDialect, index int, refused *refusals) {
	ast.Inspect(stmt, func(n ast.Node) bool {
		s, ok := n.(*ast.SelectStatement)
		if !ok || s.Qualify == nil {
			return true
		}
		pos := firstLocated([]ast.Expression{s.Qualify})
		if pos.Line == 0 {
			pos = s.Pos
		}
		q := qualifyQuery{from: from, visible: s.Columns}
		if hint := q.wrap(s); hint != "" {
			refused.add(index, &UnsupportedConstructError{Construct: "QUALIFY", Pos: pos, Target: to, Hint: hint})
			// Other checks can still inspect the rest of this statement.
			s.Qualify = nil
		}
		return true
	})
}

type qualifyQuery struct {
	from    keywords.SQLDialect
	visible []ast.Expression
	inner   *ast.SelectStatement
	next    int
	aliases map[string]bool
	refs    map[ast.Expression]ast.Expression
}

func (q *qualifyQuery) wrap(s *ast.SelectStatement) string {
	for _, c := range s.Columns {
		if isStarItem(c) {
			return "list the columns explicitly so the outer SELECT can omit the window results"
		}
	}
	if why := derivedColumnsUnnamed(s.Columns); why != "" {
		return why + ", so give each expression a distinct alias"
	}
	if len(s.DistinctOnColumns) > 0 || s.For != nil || hasTrailingExtras(s.Extras) {
		return "put the window results in a subquery before applying the other clauses"
	}
	inner := *s
	q.inner = &inner
	outer := ast.QueryTailFrom(s).Select()
	outer.Pos, outer.Distinct, outer.Top = s.Pos, s.Distinct, s.Top
	outer.Where = s.Qualify
	inner.Qualify, inner.With, inner.Distinct, inner.Top = nil, nil, false, nil
	clearTail(&inner)
	q.aliases = make(map[string]bool)
	q.refs = make(map[ast.Expression]ast.Expression)
	for _, c := range s.Columns {
		outer.Columns = append(outer.Columns, qualifyName(c))
	}
	if hint := q.filter(outer.Where); hint != "" {
		return hint
	}
	sortColumns := q.inner.Columns
	if outer.Distinct {
		sortColumns = q.visible
	}
	for i := range outer.OrderBy {
		key := &outer.OrderBy[i].Expression
		if _, literal := (*key).(*ast.LiteralValue); literal {
			continue
		}
		if name := q.lookup(*key, sortColumns); name != nil {
			*key = name
			continue
		}
		// Adding the sort key to DISTINCT would change which rows survive.
		// https://www.postgresql.org/docs/current/sql-select.html#SQL-DISTINCT
		if outer.Distinct {
			return "include the ORDER BY expression in the SELECT DISTINCT list"
		}
		// A select alias in a compound key is in scope only outside.
		if q.usesAlias(*key) {
			if hint := q.filter(*key); hint != "" {
				return hint
			}
			continue
		}
		*key = q.hidden(*key)
	}
	// Snowflake resolves an ambiguous name to the input column first.
	// https://docs.snowflake.com/en/sql-reference/name-resolution
	if q.from == dSnowflake && len(q.aliases) != 0 {
		var clash bool
		ast.Inspect(&inner, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectStatement:
				return x == &inner
			case *ast.Identifier:
				clash = clash || q.aliases[strings.ToLower(x.Name)]
			}
			return !clash
		})
		if clash {
			return "choose an alias that does not match an input column used in the query"
		}
	}
	// Visit only the outer expressions. A projected function keeps its
	// arguments and its complete window specification in the inner query.
	_ = rules.RewriteExpressions(outer, func(e ast.Expression) (ast.Expression, error) {
		return q.refs[e], nil
	})
	outer.With = s.With
	outer.From = []ast.TableReference{{Subquery: &inner, Alias: "qualified"}}
	*s = *outer
	return ""
}

func qualifyName(c ast.Expression) ast.Expression {
	switch x := c.(type) {
	case *ast.Identifier:
		return columnName(x)
	case *ast.AliasedExpression:
		return &ast.Identifier{Name: x.Alias, Quotes: x.AliasQuote}
	}
	return nil
}

// alias returns the select item that the name e stands for. ClickHouse tells
// names apart by letter case.
// https://clickhouse.com/docs/sql-reference/syntax#identifiers
func (q *qualifyQuery) alias(e ast.Expression) (ast.Expression, *ast.AliasedExpression, bool) {
	item, a, ok := resolveSelectItem(e, q.visible)
	if id, name := e.(*ast.Identifier); name && ok && a != nil && q.from == dClickHouse && id.Name != a.Alias {
		return nil, nil, false
	}
	return item, a, ok
}

func (q *qualifyQuery) usesAlias(e ast.Expression) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		if id, ok := n.(*ast.Identifier); ok && id.Table == "" {
			_, _, found = q.alias(id)
		}
		return !found
	})
	return found
}

// Collect replacements from the top down so an aggregate or a window
// function moves as a unit. Its arguments are not separate projections.
func (q *qualifyQuery) filter(e ast.Expression) string {
	var hint string
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectStatement, *ast.SetOperation:
			hint = "move the subquery into a named select item so its correlated names stay in scope"
			return false
		case *ast.FunctionCall:
			if x.Over == nil && x.Filter == nil && len(x.WithinGroup) == 0 && !isAggregateName(x.Name) {
				return true
			}
			if name := q.lookup(x, q.inner.Columns); name != nil {
				q.refs[x] = name
				return false
			}
			if !q.expandAliases(x) {
				hint = "compute the alias used inside the window function in a separate subquery"
				return false
			}
			q.refs[x] = q.hidden(x)
			return false
		case *ast.Identifier:
			if _, a, ok := q.alias(x); ok {
				q.aliases[strings.ToLower(a.Alias)] = true
			}
			name := q.lookup(x, q.inner.Columns)
			if name == nil {
				name = q.hidden(x)
			}
			q.refs[x] = name
			return false
		}
		return true
	})
	return hint
}

// A window in the inner list cannot refer to a sibling alias.
// https://www.postgresql.org/docs/current/sql-select.html#SQL-WINDOW
func (q *qualifyQuery) expandAliases(f *ast.FunctionCall) bool {
	safe := true
	walkExpr(reflect.ValueOf(f), func(parent any, slot reflect.Value, id *ast.Identifier) bool {
		item, alias, ok := q.alias(id)
		if !ok {
			return false
		}
		q.aliases[strings.ToLower(alias.Alias)] = true
		if q.from == dSnowflake {
			// Keep the input name for the ambiguity check.
			return false
		}
		safe = safe && repeatable(item) && setSlot(slot, groupUnder(parent, cloneExpr(item)))
		return safe
	})
	return safe
}

// Only original aliases can resolve a source name. An earlier hidden column
// named qualify_1 must never capture a later reference to t.qualify_1.
func (q *qualifyQuery) lookup(e ast.Expression, cols []ast.Expression) ast.Expression {
	if _, a, ok := q.alias(e); ok && a != nil {
		return qualifyName(a)
	}
	for _, c := range cols {
		item, _, _ := unalias(c)
		// Fold only the unquoted function name. Literal values inside
		// the call can differ in case, and two ? tokens bind separately.
		candidate := e
		if f, ok := e.(*ast.FunctionCall); ok && f.NameQuote == 0 {
			if other, ok := item.(*ast.FunctionCall); ok && other.NameQuote == 0 && strings.EqualFold(f.Name, other.Name) {
				copy := *f
				copy.Name = other.Name
				candidate = &copy
			}
		}
		if sameColumnRef(candidate, item) && !strings.Contains(exprText(candidate), "?") {
			return qualifyName(c)
		}
	}
	return nil
}

func (q *qualifyQuery) hidden(e ast.Expression) ast.Expression {
	for {
		q.next++
		name := "qualify_" + strconv.Itoa(q.next)
		taken := false
		for _, c := range q.visible {
			if strings.EqualFold(columnNameOf(c), name) {
				taken = true
				break
			}
		}
		if !taken {
			q.inner.Columns = append(q.inner.Columns, &ast.AliasedExpression{Expr: e, Alias: name})
			return &ast.Identifier{Name: name}
		}
	}
}
