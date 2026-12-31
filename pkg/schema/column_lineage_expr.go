// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"reflect"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// expression returns the inputs of e. self is the select item that e belongs
// to, or -1.
func (t *columnTracer) expression(e ast.Expression, scope *lineageScope, self int) lineageValue {
	set := lineageSet{tracer: t}
	t.walk(e, scope, self, &set)
	return set.lineageValue
}

func (t *columnTracer) walk(node ast.Node, scope *lineageScope, self int, set *lineageSet) {
	if set.issue != nil {
		return
	}
	t.depth++
	defer func() { t.depth-- }()
	if t.depth > columnLineageDepth || !t.spend(0) {
		set.fail(lineageLimit())
		return
	}
	// Children has value receivers, which a typed nil in a hand-built tree
	// would crash.
	if v := reflect.ValueOf(node); !v.IsValid() || v.Kind() == reflect.Pointer && v.IsNil() {
		set.fail(lineageIssue("missing expression"))
		return
	}

	children := func(nodes []ast.Node) {
		for _, n := range nodes {
			t.walk(n, scope, self, set)
		}
	}
	operands := func(n ast.Node) {
		nodes := n.Children()
		if len(nodes) == 0 {
			set.fail(lineageIssue("%T without an operand", n))
		}
		children(nodes)
	}
	switch x := node.(type) {
	case *ast.Identifier:
		if isWildcard(x) {
			set.add(t.wildcardRow(x, scope))
			return
		}
		set.add(t.identifier(x, scope, self))
	case *ast.StarExpression:
		set.add(t.row(t.wildcard(x, scope)))

	case *ast.SelectStatement, *ast.SetOperation, *ast.Values, *ast.PipeQuery:
		// The columns of a row or array subquery make up one value.
		set.add(t.row(t.query(x.(ast.Statement), scope.env, scope)))
	case *ast.ExistsExpression:
		set.fail(lineageIssue("EXISTS depends on rows, not on column values").at(x.Pos))

	case *ast.FunctionCall:
		t.function(x, scope, self, set)
	case *ast.WindowSpec:
		t.window(x, scope, self, set)
	case *ast.FieldAccessExpression:
		if p, ok := x.Expr.(*ast.ParenthesizedExpression); ok && p != nil && !x.IsCall {
			if id, ok := p.Expr.(*ast.Identifier); ok && id != nil && id.Table == "" {
				if v, ok := t.rowField(id.Name, x.Field, scope); ok {
					set.add(v)
					return
				}
			}
		}
		operands(x)
	case *ast.InExpression:
		if x.Bare {
			set.fail(lineageIssue("unsupported IN without parentheses").at(x.Pos))
			return
		}
		children(x.Children())
	case *ast.IsPredicateExpression:
		// The other children name types.
		t.walk(x.Expr, scope, self, set)
	case *ast.BinaryExpression:
		if x.Lambda {
			t.lambda(x, scope, self, set)
			return
		}
		for _, operand := range []ast.Expression{x.Left, x.Right} {
			// DuckDB filters the column names with * LIKE 'a%'.
			star, ok := operand.(*ast.StarExpression)
			if id, isID := operand.(*ast.Identifier); ok && star != nil || isID && id != nil && isWildcard(id) {
				set.fail(lineageIssue("unsupported wildcard as an operand of %s", x.Operator).at(x.Pos))
				return
			}
		}
		children(x.Children())

	case *ast.LiteralValue, *ast.TypedLiteral, *ast.SystemVariable, *ast.UnicodeEscapeExpression:
	case *ast.ObjectLiteral:
		if x.Wildcard != nil {
			t.walk(x.Wildcard, scope, self, set)
			return
		}
		for _, entry := range x.Entries {
			// In DuckDB's {a: b}, a names the field. The keys of a map are values.
			if _, name := entry.Key.(*ast.Identifier); !name || x.Map || x.JSON {
				t.walk(entry.Key, scope, self, set)
			}
			t.walk(entry.Value, scope, self, set)
		}
	case *ast.ClauseArgument:
		// A COLUMNS clause holds only paths. PASSING can hold columns, as text.
		if !strings.HasPrefix(strings.ToUpper(x.Clause), "COLUMNS") {
			set.fail(lineageIssue("unsupported clause of a table function").at(x.Pos))
			return
		}
		t.walk(x.Head, scope, self, set)
	case *ast.StaticMemberExpression:
		if x.AsCast {
			t.walk(x.Target, scope, self, set)
			return
		}
		children(x.Children())

	// Children returns every operand of these. Those of the first group can
	// have none.
	case *ast.ArrayConstructorExpression, *ast.IntervalExpression, *ast.KeywordArgument, *ast.ListExpression,
		*ast.NextValueForExpression,
		*ast.TupleExpression, *ast.WindowFrame, *ast.WindowFrameBound:
		children(node.Children())
	case *ast.AliasedExpression, *ast.AllExpression, *ast.AnyAllExpression, *ast.AnyExpression,
		*ast.ArraySliceExpression, *ast.ArraySubscriptExpression, *ast.AssignmentExpression, *ast.AtTimeZoneExpression,
		*ast.BetweenExpression, *ast.CaseExpression, *ast.CastExpression, *ast.CollateExpression, *ast.ConnectByRootExpression,
		*ast.ExtractExpression,
		*ast.JSONObjectEntry, *ast.KeepClause, *ast.MatchAgainstExpression,
		*ast.NamedArgument, *ast.ODBCEscape, *ast.OrderByExpression, *ast.OuterJoinMarker,
		*ast.ParenthesizedExpression, *ast.PositionExpression, *ast.SubqueryExpression, *ast.SubstringExpression,
		*ast.TernaryExpression, *ast.UnaryExpression, *ast.VariantPath, *ast.WhenClause:
		operands(node)
	default:
		// Some nodes hold SQL as text. Never report inputs without it.
		set.fail(lineageIssue("unsupported expression %T", node))
	}
}

// rowField resolves (name).field when name is a table, not a column.
func (t *columnTracer) rowField(name, field string, scope *lineageScope) (lineageValue, bool) {
	if scope.rows != nil {
		if _, ok := scope.rows.find(name); ok || field == "*" {
			return lineageValue{}, false
		}
	}
	src, issue := scope.lookupSource([3]string{name}, 2, false)
	if src == nil || issue != nil {
		return lineageValue{}, false
	}
	return src.rel.column(field)
}

func (t *columnTracer) function(f *ast.FunctionCall, scope *lineageScope, self int, set *lineageSet) {
	name := strings.ToLower(f.Name)
	if name == "columns" || name == "untuple" {
		set.fail(lineageIssue("unsupported column list function %s", f.Name).at(f.Pos))
		return
	}
	t.receiver(f, scope, set)
	skip, issue := t.keywordArgument(name, f.Arguments, scope)
	if issue != nil {
		set.fail(issue.at(f.Pos))
		return
	}
	for i, arg := range f.Arguments {
		if i == skip {
			continue
		}
		if id, ok := arg.(*ast.Identifier); ok && id != nil && isWildcard(id) && id.Table == "" && name == "count" && !f.Distinct {
			continue
		}
		t.walk(arg, scope, self, set)
	}
	for _, child := range f.Children()[len(f.Arguments):] {
		t.walk(child, scope, self, set)
	}
}

// Schemas and namespaces of functions, for names that no known column or table has.
var functionSchemas = wordSet(`dbo sys pg_catalog information_schema public extensions safe net keys aead hll_count ml ai`)

// receiver adds the column whose method f is, as in t.geo.STAsText().
func (t *columnTracer) receiver(f *ast.FunctionCall, scope *lineageScope, set *lineageSet) {
	parts, n := f.NameDots().Parts(f.Name, f.NameQuote)
	if n < 2 {
		return
	}
	for s := scope; s != nil && s.params != nil; s = s.outer {
		if slices.ContainsFunc(s.params, func(p string) bool { return strings.EqualFold(p, parts[0]) }) {
			return
		}
	}
	if n > 2 {
		if src, _ := scope.lookupSource([3]string{parts[0]}, 2, f.NameQuote.Part(n-1)); src != nil {
			if v, ok := src.rel.column(parts[1]); ok {
				set.add(v)
				return
			}
		}
	}
	if name := strings.ToLower(parts[0]); functionSchemas[name] || strings.HasPrefix(name, "dbms_") || strings.HasPrefix(name, "utl_") {
		src, _ := scope.lookupSource([3]string{parts[0]}, 2, f.NameQuote.Part(n-1))
		known := src != nil
		for s := scope; s != nil && !known; s = s.outer {
			if s.rows != nil {
				_, known = s.rows.find(parts[0])
			}
		}
		if !known {
			return
		}
	}
	if _, ok := t.bareIn(parts[0], f.NameQuote.Part(n-1), scope); ok {
		set.fail(lineageIssue("%q names a column or table, or the schema of function %s", parts[0], f.Name).at(f.Pos))
	}
}

// Words that some functions take as an argument without quotes.
var (
	unitWords = wordSet(`year quarter month dayofyear day dayofweek dayofweekiso week weekiso weekday hour minute second millisecond
		microsecond nanosecond isoweek isoyear isodow epoch epoch_second epoch_millisecond decade century millennium years quarters months
		weeks days hours minutes seconds milliseconds microseconds nanoseconds yy yyyy qq q mm m dy y dd d wk ww dw hh mi n ss s ms mcs
		ns us iso_week tzoffset tz timezone_hour timezone_minute`)
	typeWords = wordSet(`int integer bigint smallint tinyint bit decimal numeric money smallmoney float real date datetime datetime2
		smalldatetime datetimeoffset time char varchar nchar nvarchar text ntext binary varbinary image uniqueidentifier xml sql_variant
		signed unsigned json double year hierarchyid sysname`)
	expressionUnits = wordSet("date_part datepart date_trunc datetrunc date_diff datediff date_add date_sub")

	weekdays = wordSet("sunday monday tuesday wednesday thursday friday saturday")
)

func wordSet(words string) map[string]bool {
	set := make(map[string]bool)
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// keywordArgument returns the position of an argument that is a date part or a
// type name, or -1. Dialects write it first or last, as in
// DATE_TRUNC(month, d) and DATE_TRUNC(d, MONTH).
func (t *columnTracer) keywordArgument(function string, args []ast.Expression, scope *lineageScope) (int, *ValidationError) {
	first, last, units := false, false, true
	switch n := len(args); function {
	case "datediff", "dateadd", "datediff_big", "timestampdiff", "timestampadd":
		first = n == 3
	case "date_bucket":
		first = n >= 3
	case "datepart", "datename", "datetrunc", "date_part":
		first = n == 2
	case "timestamp_trunc", "datetime_trunc", "time_trunc", "last_day":
		last = n >= 2
	case "date_trunc":
		first, last = n >= 2, n >= 2
	case "date_diff", "datetime_diff", "timestamp_diff", "time_diff", "date_add", "date_sub":
		first, last = n == 3, n == 3
	case "convert", "try_convert":
		first, last, units = n >= 2, n == 2, false
	}
	if !first && !last {
		return -1, nil
	}
	head, tail := args[0], args[len(args)-1]
	first = first && isKeywordWord(head, units)
	last = last && isKeywordWord(tail, units)
	if l, ok := head.(*ast.LiteralValue); ok && l != nil && last && units {
		if l.Type != "placeholder" {
			last = false // DATE_TRUNC('day', month) has its unit in the string.
		} else if v := t.expression(tail, scope, -1); v.issue == nil {
			return -1, lineageIssue("the last argument of %s can be a column or a keyword", strings.ToUpper(function))
		}
	}
	switch {
	case first && last:
		a, b := t.expression(head, scope, -1), t.expression(tail, scope, -1)
		switch {
		case a.same(b), a.issue != nil && b.issue == nil:
			return 0, nil
		case a.issue == nil && b.issue != nil:
			return len(args) - 1, nil
		}
		return -1, lineageIssue("the first or the last argument of %s can be a keyword", strings.ToUpper(function))
	case first:
		// PostgreSQL and DuckDB read an expression where others read a keyword.
		if id, ok := head.(*ast.Identifier); ok && expressionUnits[function] {
			if _, found := t.bareIn(id.Name, false, scope); found {
				return -1, lineageIssue("%q can be a column or a keyword of %s", id.Name, strings.ToUpper(function))
			}
		}
		return 0, nil
	case last:
		return len(args) - 1, nil
	}
	return -1, nil
}

func isKeywordWord(e ast.Expression, units bool) bool {
	words := typeWords
	if units {
		words = unitWords
	}
	switch x := e.(type) {
	case *ast.Identifier:
		return x != nil && x.Table == "" && !x.Quoted && x.QuoteStyle == 0 && x.Quotes == 0 && words[strings.ToLower(x.Name)]
	case *ast.FunctionCall:
		// VARCHAR(10) as a type and WEEK(MONDAY) as a date part.
		if x == nil || !words[strings.ToLower(x.Name)] || len(x.Arguments) == 0 {
			return false
		}
		return !slices.ContainsFunc(x.Arguments, func(arg ast.Expression) bool {
			if units {
				id, ok := arg.(*ast.Identifier)
				return !ok || id == nil || id.Table != "" || !weekdays[strings.ToLower(id.Name)]
			}
			if id, ok := arg.(*ast.Identifier); ok && id != nil {
				return !strings.EqualFold(id.Name, "max")
			}
			_, ok := arg.(*ast.LiteralValue)
			return !ok
		})
	}
	return false
}

// window follows OVER w and OVER (w ...) to the WINDOW clause.
func (t *columnTracer) window(w *ast.WindowSpec, scope *lineageScope, self int, set *lineageSet) {
	named := func(name string) {
		if name == "" || set.issue != nil {
			return
		}
		for s := scope; s != nil; s = s.outer {
			if s.stmt == nil {
				continue
			}
			for i := range s.stmt.Windows {
				if def := &s.stmt.Windows[i]; strings.EqualFold(def.Name, name) {
					for _, other := range s.stmt.Windows[i+1:] {
						if strings.EqualFold(other.Name, name) {
							set.fail(caseIssue(name))
							return
						}
					}
					// The definition carries its own name.
					t.walk(&ast.WindowSpec{BaseWindow: def.BaseWindow, PartitionBy: def.PartitionBy, OrderBy: def.OrderBy,
						FrameClause: def.FrameClause}, s, self, set)
					return
				}
			}
			break
		}
		set.fail(lineageIssue("window %q is not defined", name))
	}
	named(w.Name)
	named(w.BaseWindow)
	for _, child := range w.Children() {
		t.walk(child, scope, self, set)
	}
}

// lambda walks the body of x -> f(x, column). The parameters stand for
// elements of the other arguments of the call.
func (t *columnTracer) lambda(b *ast.BinaryExpression, scope *lineageScope, self int, set *lineageSet) {
	params := []ast.Expression{b.Left}
	switch x := b.Left.(type) {
	case *ast.TupleExpression:
		if x != nil {
			params = x.Expressions
		}
	case *ast.ParenthesizedExpression:
		if x != nil {
			params[0] = x.Expr
		}
	}
	inner := &lineageScope{outer: scope, env: scope.env, rows: &lineageRelation{}, params: make([]string, len(params))}
	for i, p := range params {
		if typed, ok := p.(*ast.LambdaParameter); ok && typed != nil {
			p = typed.Name
		}
		id, ok := p.(*ast.Identifier)
		if !ok || id == nil {
			set.fail(lineageIssue("unsupported lambda parameter").at(b.Pos))
			return
		}
		inner.params[i] = id.Name
	}
	t.walk(b.Right, inner, self, set)
}
