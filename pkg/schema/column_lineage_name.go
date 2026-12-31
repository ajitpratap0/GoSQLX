// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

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
		if x != nil && strings.EqualFold(x.Name, "unnest") && (len(x.Arguments) != 1 || t.composite(x.Arguments[0], scope)) {
			return unknownRelation(lineageIssue("UNNEST of a struct can return several columns").at(x.Pos))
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

// composite reports whether e is known to be a struct or a row, which DuckDB
// expands to one column per field in SELECT unnest(e).
func (t *columnTracer) composite(e ast.Expression, scope *lineageScope) bool {
	for range columnLineageDepth {
		switch x := e.(type) {
		case *ast.ParenthesizedExpression:
			if x == nil {
				return false
			}
			e = x.Expr
			continue
		case *ast.AliasedExpression:
			if x == nil {
				return false
			}
			e = x.Expr
			continue
		case *ast.ObjectLiteral:
			return x != nil && !x.Map
		case *ast.TupleExpression, *ast.FieldAccessExpression:
			return true
		case *ast.CastExpression:
			return x != nil && compositeType(x.Type)
		case *ast.FunctionCall:
			if x == nil {
				return false
			}
			name := strings.ToLower(x.Name)
			if name == "row" || strings.HasPrefix(name, "struct_") {
				return true
			}
			// Other functions can return an argument, except those that make a list.
			return !strings.Contains(name, "list") && !strings.Contains(name, "array") &&
				slices.ContainsFunc(x.Arguments, func(arg ast.Expression) bool { return t.composite(arg, scope) })
		case *ast.CaseExpression:
			return x != nil && (t.composite(x.ElseClause, scope) ||
				slices.ContainsFunc(x.WhenClauses, func(w ast.WhenClause) bool { return t.composite(w.Result, scope) }))
		case *ast.SubqueryExpression:
			if x == nil {
				return false
			}
			rel := t.query(x.Subquery, scope.env, scope)
			return slices.ContainsFunc(rel.cols, func(c lineageColumn) bool { return c.value.composite })
		case *ast.Identifier:
			if x == nil || isWildcard(x) {
				return false
			}
			if x.Table == "" {
				for s := scope; s != nil; s = s.outer {
					if s.rows != nil {
						if _, ok := s.rows.find(x.Name); ok {
							break
						}
						if src, _ := (&lineageScope{sources: s.sources}).lookupSource([3]string{x.Name}, 2, false); src != nil {
							return true
						}
					}
				}
			}
			return t.identifier(x, scope, -1).composite
		}
		break
	}
	return false
}

func compositeType(name string) bool {
	name = strings.ToUpper(strings.TrimSpace(name))
	return (strings.HasPrefix(name, "STRUCT") || strings.HasPrefix(name, "ROW")) && !strings.HasSuffix(name, "]")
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
	src, issue := scope.lookupSource(parts, n, id.Quotes.Part(1))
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
	repeated := func(name string) bool {
		i := at(name)
		return slices.ContainsFunc(r.cols[i+1:], func(c lineageColumn) bool { return strings.EqualFold(c.name, name) })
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
		if repeated(a.Alias) {
			return unknownRelation(lineageIssue("wildcard modifier names column %q, which occurs more than once", a.Alias).at(id.Pos))
		}
		r.cols[at(a.Alias)].value = t.expression(a.Expr, scope, -1)
	}
	names := make([]string, len(r.cols))
	for _, a := range x.Rename {
		i := at(a.Column)
		if i < 0 {
			return missing(a.Column)
		}
		if repeated(a.Column) {
			return unknownRelation(lineageIssue("wildcard modifier names column %q, which occurs more than once", a.Column).at(id.Pos))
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
func (scope *lineageScope) lookupSource(parts [3]string, n int, quoted bool) (*lineageSource, *ValidationError) {
	var first *lineageSource
	name := parts[min(max(n-2, 0), 1)]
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
		switch {
		case found == nil:
		case first != nil:
			return nil, caseIssue(name)
		case !differ(name, quoted, found.name, found.quoted):
			return found, nil
		default:
			// An outer table can be the one that is meant.
			first = found
		}
	}
	return first, nil
}

// Words without parentheses that are not columns, for names that no table has.
var constantNames = wordSet(`sysdate systimestamp level user uid rowid current_schema current_catalog current_role current_database
	current_warehouse sessiontimezone dbtimezone`)

// Those of them that can also name a column, with quotes or in some dialects.
var reservedNames = wordSet(`user current_user session_user system_user current_role current_schema current_catalog current_database
	current_date current_time current_timestamp localtime localtimestamp`)

func (t *columnTracer) identifier(id *ast.Identifier, scope *lineageScope, self int) lineageValue {
	if id.Name == "" {
		return lineageValue{issue: lineageIssue("identifier without a name")}
	}
	if isScopedPseudoColumn(id) || strings.HasPrefix(id.Name, "@@") && !id.Quoted {
		return lineageValue{}
	}
	if id.Table == "" {
		v, found := t.bare(id, scope, self)
		if found && reservedNames[strings.ToLower(id.Name)] && !id.Quoted && !id.Quotes.Part(0) && id.QuoteStyle == 0 {
			v = lineageValue{issue: lineageIssue("%q names a column and a function without parentheses", id.Name).at(id.Pos)}
		}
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
	src, issue := scope.lookupSource(parts, n, id.Quotes.Part(1))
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
		if src, _ := scope.lookupSource([3]string{parts[0]}, 2, id.Quotes.Part(n-1)); src != nil {
			if v, ok := src.rel.column(parts[1]); ok {
				return v
			}
		}
	}
	if v, ok := t.bareIn(parts[0], id.Quotes.Part(n-1), scope); ok {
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
	v, found := t.bareIn(id.Name, quotedName(id), block)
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
func (t *columnTracer) bareIn(name string, quoted bool, scope *lineageScope) (lineageValue, bool) {
	for s := scope; s != nil; s = s.outer {
		if s.rows == nil {
			continue
		}
		if i, ok := s.rows.at(name); ok {
			v, _ := s.rows.find(name)
			if i >= 0 {
				if c := &s.rows.cols[i]; c.name == "" || differ(name, quoted, c.name, c.quoted) {
					return t.unlessOuter(v, name, s.outer), true
				}
			}
			return v, true
		}
		// The name of a table stands for its whole row.
		if src, issue := (&lineageScope{sources: s.sources}).lookupSource([3]string{name}, 2, quoted); issue != nil {
			return lineageValue{issue: issue}, true
		} else if src != nil {
			return t.unlessOuter(t.row(src.rel), name, s.outer), true
		}
		if s.rows.unknown != nil {
			return lineageValue{issue: s.rows.unknown}, true
		}
		if v, ok := s.rows.column(name); ok {
			return t.unlessOuter(v, name, s.outer), true
		}
	}
	return lineageValue{}, false
}

// unlessOuter returns v, the value of a match that not every dialect sees, if
// no enclosing query has a column of that name.
func (t *columnTracer) unlessOuter(v lineageValue, name string, scope *lineageScope) lineageValue {
	for s := scope; s != nil && v.issue == nil; s = s.outer {
		if !t.spend(0) {
			return lineageValue{issue: lineageLimit()}
		}
		if s.rows == nil {
			continue
		}
		if _, ok := s.rows.at(name); ok || s.rows.unknown != nil {
			return lineageValue{issue: lineageIssue("%q can be a column of this query or of an enclosing one", name)}
		}
	}
	return v
}
