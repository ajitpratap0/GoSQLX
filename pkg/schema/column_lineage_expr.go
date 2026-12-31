// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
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

	case *ast.SelectStatement, *ast.SetOperation, *ast.Values:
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
	case *ast.BinaryExpression:
		if x.Lambda {
			t.lambda(x, scope, self, set)
			return
		}
		children(x.Children())

	case *ast.LiteralValue, *ast.TypedLiteral, *ast.SystemVariable, *ast.NextValueForExpression, *ast.UnicodeEscapeExpression:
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
	case *ast.ArrayConstructorExpression, *ast.IntervalExpression, *ast.KeywordArgument, *ast.ListExpression, *ast.ObjectLiteral,
		*ast.TupleExpression, *ast.WindowFrame, *ast.WindowFrameBound:
		children(node.Children())
	case *ast.AliasedExpression, *ast.AllExpression, *ast.AnyAllExpression, *ast.AnyExpression,
		*ast.ArraySliceExpression, *ast.ArraySubscriptExpression, *ast.AssignmentExpression, *ast.AtTimeZoneExpression,
		*ast.BetweenExpression, *ast.CaseExpression, *ast.CastExpression, *ast.CollateExpression, *ast.ConnectByRootExpression,
		*ast.ExtractExpression, *ast.IsPredicateExpression,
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
	src, issue := scope.lookupSource([3]string{name}, 2)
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

// Words that some functions take as an argument without quotes.
var (
	unitWords = wordSet(`year quarter month dayofyear day dayofweek dayofweekiso week weekiso weekday hour minute second millisecond
		microsecond nanosecond isoweek isoyear isodow epoch epoch_second epoch_millisecond decade century millennium years quarters months
		weeks days hours minutes seconds milliseconds microseconds nanoseconds yy yyyy qq q mm m dy y dd d wk ww dw hh mi n ss s ms mcs
		ns us iso_week tzoffset tz timezone_hour timezone_minute`)
	typeWords = wordSet(`int integer bigint smallint tinyint bit decimal numeric money smallmoney float real date datetime datetime2
		smalldatetime datetimeoffset time char varchar nchar nvarchar text ntext binary varbinary image uniqueidentifier xml sql_variant
		signed unsigned json double year hierarchyid sysname`)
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
		id, ok := p.(*ast.Identifier)
		if !ok || id == nil {
			set.fail(lineageIssue("unsupported lambda parameter").at(b.Pos))
			return
		}
		inner.params[i] = id.Name
	}
	t.walk(b.Right, inner, self, set)
}

func isWildcard(id *ast.Identifier) bool {
	return id.Name == "*" && !id.Quoted && !id.Quotes.Part(0)
}

// wildcard expands a select item that stands for several columns. It returns
// nil for any other expression.
func (t *columnTracer) wildcard(e ast.Expression, scope *lineageScope) *lineageRelation {
	for range columnLineageDepth {
		p, ok := e.(*ast.ParenthesizedExpression)
		if !ok || p == nil {
			break
		}
		e = p.Expr
	}
	switch x := e.(type) {
	case *ast.Identifier:
		if x != nil && isWildcard(x) {
			return t.star(x, scope)
		}
	case *ast.FieldAccessExpression:
		if x != nil && x.Field == "*" && !x.Quoted {
			return unknownRelation(lineageIssue("wildcard over a composite value").at(x.Pos))
		}
	case *ast.FunctionCall:
		if x != nil && (strings.EqualFold(x.Name, "COLUMNS") || strings.EqualFold(x.Name, "untuple")) {
			return unknownRelation(lineageIssue("unsupported column list function %s", x.Name).at(x.Pos))
		}
	case *ast.StarExpression:
		if x == nil {
			return nil
		}
		id, ok := x.Star.(*ast.Identifier)
		if !ok || id == nil || x.Ilike != nil || x.ExceptPattern != nil || len(x.Apply) != 0 {
			return unknownRelation(lineageIssue("unsupported wildcard modifier"))
		}
		return t.modifiedStar(x, t.star(id, scope), id, scope)
	}
	return nil
}

func (t *columnTracer) star(id *ast.Identifier, scope *lineageScope) *lineageRelation {
	if id.Table == "" {
		for ; scope != nil; scope = scope.outer {
			if scope.params == nil {
				if scope.rows != nil && (len(scope.rows.cols) != 0 || scope.rows.star != nil) {
					return scope.rows
				}
				break
			}
		}
		return unknownRelation(lineageIssue("wildcard without a table").at(id.Pos))
	}
	parts, n := id.NameDots().Parts(id.Table+"."+id.Name, id.Quotes)
	src, issue := scope.lookupSource(parts, n)
	if issue == nil && src == nil {
		issue = lineageIssue("%q in a wildcard is not a table in FROM", id.Table)
	}
	if issue != nil {
		return unknownRelation(issue.at(id.Pos))
	}
	return src.rel
}

// modifiedStar applies EXCLUDE, REPLACE and RENAME, in this order.
func (t *columnTracer) modifiedStar(x *ast.StarExpression, all *lineageRelation, id *ast.Identifier, scope *lineageScope) *lineageRelation {
	if all.unknown != nil || all.open != nil {
		return unknownRelation(all.star)
	}
	if !t.spend(len(all.cols)) {
		return unknownRelation(lineageLimit())
	}
	r := &lineageRelation{cols: slices.Clone(all.cols), star: all.star}
	at := func(name string) int {
		return slices.IndexFunc(r.cols, func(c lineageColumn) bool { return strings.EqualFold(c.name, name) })
	}
	missing := func(name string) *lineageRelation {
		return unknownRelation(lineageIssue("wildcard modifier names the unknown column %q", name).at(id.Pos))
	}
	for _, name := range x.Exclude {
		if at(name) < 0 {
			return missing(name)
		}
		r.cols = slices.DeleteFunc(r.cols, func(c lineageColumn) bool { return strings.EqualFold(c.name, name) })
	}
	for _, a := range x.Replace {
		if a == nil || at(a.Alias) < 0 {
			return missing("REPLACE")
		}
		r.cols[at(a.Alias)].value = t.expression(a.Expr, scope, -1)
	}
	names := make([]string, len(r.cols))
	for _, a := range x.Rename {
		i := at(a.Column)
		if i < 0 {
			return missing(a.Column)
		}
		names[i] = a.Alias
	}
	for i, name := range names {
		if name != "" {
			r.cols[i].name = name
		}
	}
	return r
}

// wildcardRow is the value of a wildcard inside an expression, such as
// TO_JSON(t.*). The order of the columns does not matter there.
func (t *columnTracer) wildcardRow(id *ast.Identifier, scope *lineageScope) lineageValue {
	return t.row(t.star(id, scope))
}

// lookupSource finds the table that qualifies a column reference of n parts,
// the last of which is the column.
func (scope *lineageScope) lookupSource(parts [3]string, n int) (*lineageSource, *ValidationError) {
	for s := scope; s != nil; s = s.outer {
		var found *lineageSource
		for i := range s.sources {
			src := &s.sources[i]
			if n == 2 && strings.EqualFold(src.name, parts[0]) ||
				n == 3 && src.schema != "" && strings.EqualFold(src.schema, parts[0]) && strings.EqualFold(src.name, parts[1]) {
				if found != nil {
					return nil, lineageIssue("table qualifier %q is ambiguous", strings.Join(parts[:n-1], "."))
				}
				found = src
			}
		}
		if found != nil {
			return found, nil
		}
	}
	return nil, nil
}

// Words without parentheses that are not columns, for names that no table has.
var constantNames = wordSet(`sysdate systimestamp level user uid rowid current_schema current_catalog current_role current_database
	current_warehouse sessiontimezone dbtimezone`)

func (t *columnTracer) identifier(id *ast.Identifier, scope *lineageScope, self int) lineageValue {
	if id.Name == "" {
		return lineageValue{issue: lineageIssue("identifier without a name")}
	}
	if isScopedPseudoColumn(id) || strings.HasPrefix(id.Name, "@@") && !id.Quoted {
		return lineageValue{}
	}
	if id.Table == "" {
		v, found := t.bare(id, scope, self)
		if !found {
			if constantNames[strings.ToLower(id.Name)] && !id.Quoted {
				return lineageValue{}
			}
			issue := &ValidationError{Severity: "error", Message: fmt.Sprintf("column %q does not exist in any referenced table", id.Name)}
			v.issue = issue.at(id.Pos)
		}
		return v
	}
	return t.qualified(id, scope)
}

func (t *columnTracer) qualified(id *ast.Identifier, scope *lineageScope) lineageValue {
	parts, n := id.NameDots().Parts(id.Table+"."+id.Name, id.Quotes)
	for s := scope; s != nil && s.params != nil; s = s.outer {
		if slices.ContainsFunc(s.params, func(p string) bool { return strings.EqualFold(p, parts[0]) }) {
			return lineageValue{}
		}
	}
	src, issue := scope.lookupSource(parts, n)
	if issue != nil {
		return lineageValue{issue: issue.at(id.Pos)}
	}
	if src != nil {
		if v, ok := src.rel.column(id.Name); ok {
			return v
		}
		d := &ValidationError{Severity: "error", Message: fmt.Sprintf("column %q does not exist in table %q", id.Name, id.Table)}
		return lineageValue{issue: d.at(id.Pos)}
	}

	// A field of a struct column: address.city, or u.address.city.
	if n > 2 {
		if src, _ := scope.lookupSource([3]string{parts[0]}, 2); src != nil {
			if v, ok := src.rel.column(parts[1]); ok {
				return v
			}
		}
	}
	if v, ok := t.bareIn(parts[0], scope); ok {
		return v
	}
	if strings.EqualFold(id.Name, "nextval") || strings.EqualFold(id.Name, "currval") {
		return lineageValue{} // A sequence.
	}
	d := &ValidationError{Severity: "error", Message: fmt.Sprintf("table or alias %q is not referenced in FROM clause", id.Table)}
	return lineageValue{issue: d.at(id.Pos)}
}

// bare resolves a name without a qualifier to a column or, where dialects
// allow it, to the alias of another select item. When both exist they must
// agree, because ClickHouse prefers the alias and other dialects the column.
func (t *columnTracer) bare(id *ast.Identifier, scope *lineageScope, self int) (lineageValue, bool) {
	block := scope
	for block != nil && block.params != nil {
		if slices.ContainsFunc(block.params, func(p string) bool { return strings.EqualFold(p, id.Name) }) {
			return lineageValue{}, true
		}
		block = block.outer
	}
	if block == nil {
		return lineageValue{}, false
	}
	v, found := t.bareIn(id.Name, block)
	agree := func(o lineageValue, what string) {
		switch {
		case !found:
			v, found = o, true
		case v.issue == nil && o.issue != nil:
			v = o
		case v.issue == nil && !v.same(o):
			v = lineageValue{issue: lineageIssue("%q names a column and %s, which dialects resolve differently", id.Name, what).at(id.Pos)}
			v.issue.Suggestion = "qualify the physical column with a table name"
		}
	}
	for _, i := range block.aliases[strings.ToLower(id.Name)] {
		if i != self && !block.items[i].busy {
			agree(t.item(block, i), "an output alias")
		}
	}
	for c := block.env; c != nil && t.spend(0); c = c.outer {
		if c.def.ScalarExpr != nil && strings.EqualFold(c.def.Name, id.Name) {
			agree(t.expression(c.def.ScalarExpr, block, self), "a WITH expression")
			break
		}
	}
	return v, found
}

// bareIn resolves a name to a column of the innermost block that has it. The
// query is valid, so a column of a known table is the only candidate even when
// the columns of another table are unknown.
func (t *columnTracer) bareIn(name string, scope *lineageScope) (lineageValue, bool) {
	for s := scope; s != nil; s = s.outer {
		if s.rows == nil {
			continue
		}
		if v, ok := s.rows.find(name); ok {
			return v, true
		}
		// The name of a table stands for its whole row.
		if src, issue := (&lineageScope{sources: s.sources}).lookupSource([3]string{name}, 2); issue != nil {
			return lineageValue{issue: issue}, true
		} else if src != nil {
			return t.row(src.rel), true
		}
		if s.rows.unknown != nil {
			return lineageValue{issue: s.rows.unknown}, true
		}
		if v, ok := s.rows.column(name); ok {
			return v, true
		}
	}
	return lineageValue{}, false
}
