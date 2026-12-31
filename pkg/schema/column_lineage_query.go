// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// lineageCTE is one name of a WITH clause. The chain through outer holds the
// earlier names of the clause and then those of the enclosing queries.
type lineageCTE struct {
	outer *lineageCTE
	with  *ast.WithClause
	at    int // position in with.CTEs
	scope *lineageScope
	def   *ast.CommonTableExpr
	rel   *lineageRelation

	busy    bool
	refs    int              // self-references met while busy
	hides   bool             // a self-reference also names an outer table
	skip    bool             // read a self-reference as that outer table
	current *lineageRelation // rows of a recursive CTE found so far
}

func (c *lineageCTE) within(with *ast.WithClause) bool {
	for ; c != nil; c = c.outer {
		if c.with == with {
			return true
		}
	}
	return false
}

func (t *columnTracer) with(with *ast.WithClause, env *lineageCTE, scope *lineageScope) *lineageCTE {
	if with == nil || env.within(with) {
		return env
	}
	for i, def := range with.CTEs {
		if def != nil {
			env = &lineageCTE{outer: env, with: with, at: i, scope: scope, def: def}
		}
	}
	return env
}

// leadingWith returns a WITH clause that the parser keeps on the first SELECT
// of s although it was written before the whole operation.
func (t *columnTracer) leadingWith(s *ast.SetOperation) *ast.WithClause {
	for hoisted := false; t.spend(0); {
		if s.LeftWithHoisted {
			hoisted = true
		} else if s.LeftParenthesized && !hoisted {
			return nil
		}
		switch left := s.Left.(type) {
		case *ast.SetOperation:
			if left == nil {
				return nil
			}
			s = left
		case *ast.SelectStatement:
			if left == nil {
				return nil
			}
			return left.With
		default:
			return nil
		}
	}
	return nil
}

// query traces a query. Names that it does not define itself come from env and
// outer.
func (t *columnTracer) query(stmt ast.Statement, env *lineageCTE, outer *lineageScope) *lineageRelation {
	t.depth++
	defer func() { t.depth-- }()
	if t.depth > columnLineageDepth || !t.spend(0) {
		return unknownRelation(lineageLimit())
	}
	switch s := stmt.(type) {
	case *ast.SelectStatement:
		if s != nil {
			return t.selectBlock(s, t.with(s.With, env, outer), outer)
		}
	case *ast.SetOperation:
		if s != nil {
			return t.setOperation(s, t.with(t.leadingWith(s), env, outer), outer)
		}
	case *ast.Values:
		if s != nil {
			return t.values(s, &lineageScope{outer: outer, env: env})
		}
	case *ast.PipeQuery:
		if s != nil {
			return unknownRelation(lineageIssue("unsupported pipe query").at(s.Pos))
		}
	}
	return unknownRelation(lineageIssue("unsupported query %T", stmt))
}

func (t *columnTracer) setOperation(s *ast.SetOperation, env *lineageCTE, outer *lineageScope) *lineageRelation {
	left, right := t.query(s.Left, env, outer), t.query(s.Right, env, outer)
	if strings.EqualFold(s.Operator, "EXCEPT") && s.ColumnMatch == nil && right.star != nil {
		return left
	}
	for _, r := range []*lineageRelation{left, right} {
		if r.star != nil {
			return unknownRelation(r.star)
		}
	}
	if s.ColumnMatch != nil {
		var ok bool
		if right, ok = byName(left, right); !ok || len(s.ColumnMatch.Columns) != 0 {
			return unknownRelation(lineageIssue("unsupported %s by name of queries with different columns", s.Operator).at(s.Pos))
		}
	}
	if len(left.cols) != len(right.cols) {
		return unknownRelation(lineageIssue("the sides of %s have %d and %d columns", s.Operator, len(left.cols), len(right.cols)).at(s.Pos))
	}
	if strings.EqualFold(s.Operator, "EXCEPT") {
		return left // The right side only removes rows.
	}
	// The left side names the columns. The right one adds inputs by position.
	r := &lineageRelation{cols: slices.Clone(left.cols), unknown: left.unknown, unnamed: left.unnamed}
	for i := range r.cols {
		r.cols[i].value = t.merge(left.cols[i].value, right.cols[i].value)
	}
	return r
}

// byName puts the columns of right in the order of left. It returns false if
// the names are not the same, for which dialects differ, or not unique.
func byName(left, right *lineageRelation) (*lineageRelation, bool) {
	places := make(map[string]int, len(right.cols))
	for i, col := range right.cols {
		places[strings.ToLower(col.name)] = i
	}
	if len(places) != len(right.cols) || len(left.cols) != len(right.cols) {
		return right, false
	}
	r := *right
	r.index, r.cols = nil, make([]lineageColumn, 0, len(left.cols))
	for _, col := range left.cols {
		name := strings.ToLower(col.name)
		i, ok := places[name]
		if !ok || name == "" || differ(col.name, col.quoted, right.cols[i].name, right.cols[i].quoted) {
			return right, false
		}
		delete(places, name)
		r.cols = append(r.cols, right.cols[i])
	}
	return &r, true
}

func (t *columnTracer) values(v *ast.Values, scope *lineageScope) *lineageRelation {
	// The names differ: column1, column_0 or col0.
	r := &lineageRelation{unnamed: lineageIssue("the column can be one of VALUES, which has no name")}
	for i, row := range v.Rows {
		if i == 0 {
			r.cols = make([]lineageColumn, len(row))
			for j := range r.cols {
				r.cols[j].implicit = fmt.Sprintf("column%d", j+1)
			}
		} else if len(row) != len(r.cols) {
			return unknownRelation(lineageIssue("the rows of VALUES have different lengths"))
		}
		for j, e := range row {
			r.cols[j].value = t.merge(r.cols[j].value, t.expression(e, scope, -1))
		}
	}
	return r
}

// cte looks up a table name among the visible CTEs. selves lists the CTEs whose
// own body the name occurs in without RECURSIVE, for which it was skipped.
func (t *columnTracer) cte(name string, quoted bool, env *lineageCTE) (rel *lineageRelation, selves []*lineageCTE) {
	var with *ast.WithClause
	for c := env; c != nil; c = c.outer {
		if !t.spend(0) {
			return unknownRelation(lineageLimit()), nil
		}
		// The first CTE met of a clause is the one that the name occurs in, or
		// the last one of the clause.
		if c.with != with {
			with = c.with
			for _, later := range with.CTEs[c.at+1:] {
				if later != nil && later.ScalarExpr == nil && strings.EqualFold(later.Name, name) {
					// SQLite and ClickHouse see the later CTE, PostgreSQL only
					// after RECURSIVE. Others read the name as an outer table.
					return unknownRelation(lineageIssue("reference to the later CTE %q, which some dialects read as an outer table", name)), selves
				}
			}
		}
		if c.def.ScalarExpr != nil || !strings.EqualFold(c.def.Name, name) {
			continue
		}
		if own := c.def.NameQuote.Part(0); differ(name, quoted, c.def.Name, own) {
			// The name can also be that of another CTE or of a table.
			_, table, err := t.catalog.ResolveTable(name)
			other := table != nil || err != nil
			for o := c.outer; o != nil && !other; o = o.outer {
				if !t.spend(0) {
					return unknownRelation(lineageLimit()), nil
				}
				other = o.def.ScalarExpr == nil && strings.EqualFold(o.def.Name, name) && differ(c.def.Name, own, o.def.Name, o.def.NameQuote.Part(0))
			}
			if other {
				return unknownRelation(caseIssue(name)), selves
			}
		}
		if !c.busy {
			return t.cteRelation(c), selves
		}
		c.refs++
		if c.skip {
			selves = append(selves, c)
			continue
		}
		if c.current == nil {
			return unknownRelation(lineageIssue("recursive CTE %q has no non-recursive term", name)), selves
		}
		return c.current, selves
	}
	return nil, selves
}

func (t *columnTracer) cteRelation(c *lineageCTE) *lineageRelation {
	if c.rel != nil {
		return c.rel
	}
	c.busy = true
	if c.with.Recursive {
		if c.rel = t.recursive(c); c.rel == nil {
			c.rel = unknownRelation(lineageIssue("recursive CTE %q has no non-recursive term", c.def.Name).at(c.def.Pos))
		}
	} else {
		// Standard SQL reads a self-reference as an outer table. SQL Server
		// and Oracle read it as recursion, without the RECURSIVE keyword.
		c.skip = true
		c.rel = t.cteBody(c, c.def.Statement)
		c.skip = false
		if c.refs > 0 && recursiveForm(c.def.Statement) {
			if rel := t.recursive(c); rel != nil && c.hides {
				c.rel = agreeing(c.rel, rel, c.def.Name)
			} else if rel != nil {
				c.rel = rel
			}
		}
	}
	c.busy, c.current = false, nil

	// SEARCH and CYCLE add columns that are computed from the listed ones.
	generated := func(name string, from []string) {
		if name == "" || c.rel.star != nil {
			return
		}
		set := lineageSet{tracer: t}
		for _, column := range from {
			v, ok := c.rel.column(column)
			if !ok {
				v.issue = lineageIssue("column %q does not exist in CTE %q", column, c.def.Name)
			}
			set.add(v)
		}
		c.rel = t.concat(c.rel, &lineageRelation{cols: []lineageColumn{{name: name, value: set.lineageValue}}})
	}
	if s := c.def.Search; s != nil {
		generated(s.Set, s.By)
	}
	if s := c.def.Cycle; s != nil {
		generated(s.Set, s.Columns)
		generated(s.Using, s.Columns)
	}
	return c.rel
}

func recursiveForm(stmt ast.Statement) bool {
	op, ok := stmt.(*ast.SetOperation)
	return ok && op != nil && strings.EqualFold(op.Operator, "UNION")
}

func (t *columnTracer) cteBody(c *lineageCTE, stmt ast.Statement) *lineageRelation {
	return t.rename(t.query(stmt, c, c.scope), c.def.Columns, c.def.ColumnQuotes, "CTE "+c.def.Name)
}

// recursive starts from the first term of the body and repeats the whole body
// until no column gains an input. Inputs only grow, so this ends. It returns nil
// when the first term refers to the CTE, which no dialect reads as recursion.
func (t *columnTracer) recursive(c *lineageCTE) *lineageRelation {
	c.current, c.refs = nil, 0
	first := c.def.Statement
	if op, ok := first.(*ast.SetOperation); ok && op != nil {
		// The first term can carry the WITH clause of the whole body.
		first = op.Left
		for t.spend(0) {
			left, ok := first.(*ast.SetOperation)
			if !ok || left == nil {
				break
			}
			first = left.Left
		}
	}
	rel := t.cteBody(c, first)
	if c.refs > 0 {
		return nil
	}
	if first == c.def.Statement {
		return rel
	}
	for rel.star == nil && t.spend(len(rel.cols)) {
		c.current = rel
		next := t.cteBody(c, c.def.Statement)
		if next.star != nil || slices.EqualFunc(rel.cols, next.cols, func(a, b lineageColumn) bool {
			return a.value.issue != nil && b.value.issue != nil || a.value.same(b.value)
		}) {
			return next
		}
		rel = next
	}
	if rel.star != nil {
		return rel
	}
	return unknownRelation(lineageLimit())
}

// agreeing keeps the columns for which two readings of a CTE agree.
func agreeing(a, b *lineageRelation, name string) *lineageRelation {
	issue := lineageIssue("CTE %q refers to its own name, which dialects read as an outer table or as recursion", name)
	if a.star != nil || b.star != nil || len(a.cols) != len(b.cols) {
		return unknownRelation(issue)
	}
	r := &lineageRelation{cols: slices.Clone(a.cols), unknown: a.unknown, unnamed: a.unnamed}
	for i := range r.cols {
		if !a.cols[i].value.same(b.cols[i].value) {
			r.cols[i].value = lineageValue{issue: issue}
		}
	}
	return r
}

func (t *columnTracer) selectBlock(s *ast.SelectStatement, env *lineageCTE, outer *lineageScope) *lineageRelation {
	scope := &lineageScope{outer: outer, env: env, stmt: s, items: make([]lineageItem, len(s.Columns)), aliases: make(map[string][]int)}
	scope.rows = t.joined(scope, func() *lineageRelation { return nil }, s.From, s.Joins)
	if s.ArrayJoin != nil {
		t.arrayJoin(scope, s.ArrayJoin)
	}
	for i, e := range s.Columns {
		if a, ok := e.(*ast.AliasedExpression); ok && a != nil && a.Alias != "" {
			key := strings.ToLower(a.Alias)
			scope.aliases[key] = append(scope.aliases[key], i)
		}
	}

	r := &lineageRelation{}
	if x := s.Extras; x != nil && (x.Model != nil || x.SelectAs == ast.SelectAsValue) {
		return unknownRelation(lineageIssue("unsupported MODEL or SELECT AS VALUE").at(s.Pos))
	}
	for i, e := range s.Columns {
		if !t.spend(0) {
			return unknownRelation(lineageLimit())
		}
		col := lineageColumn{}
		if a, ok := e.(*ast.AliasedExpression); ok && a != nil {
			col.name, col.quoted, e = a.Alias, a.AliasQuote.Part(0), a.Expr
		}
		if all := t.wildcard(e, scope); all != nil {
			// A wildcard that cannot be expanded can still supply names.
			r = t.concat(r, all)
			continue
		}
		if col.name == "" {
			col.name, col.implicit = outputName(e)
			if id, ok := e.(*ast.Identifier); ok && id != nil {
				col.quoted = quotedName(id)
			}
		}
		col.value = t.item(scope, i)
		if name := assignedName(e); name != nil && col.name == "" {
			t.assignment(scope, name, e.(*ast.BinaryExpression), &col)
		}
		if col.name == "" && col.implicit == "" && r.unnamed == nil {
			r.unnamed = lineageIssue("the column can be output %d of a subquery, which has no name", i+1)
		}
		r.cols = append(r.cols, col)
	}
	r.index = nil
	return r
}

// item traces select item i once.
func (t *columnTracer) item(scope *lineageScope, i int) lineageValue {
	it := &scope.items[i]
	if !it.done {
		it.busy = true
		it.value = t.expression(scope.stmt.Columns[i], scope, i)
		it.value.composite = it.value.issue == nil && t.composite(scope.stmt.Columns[i], scope)
		it.busy, it.done = false, true
	}
	return it.value
}

// outputName returns the name of a select item without an alias, and the name
// PostgreSQL derives for an expression.
func outputName(e ast.Expression) (name, implicit string) {
	parens := false
	for range columnLineageDepth {
		switch x := e.(type) {
		case *ast.ParenthesizedExpression:
			if x == nil {
				return "", ""
			}
			e = x.Expr
			continue
		case *ast.Identifier:
			if x == nil || isScopedPseudoColumn(x) {
				return "", ""
			}
			if parens {
				return "", x.Name
			}
			return x.Name, ""
		case *ast.CastExpression:
			if x == nil {
				return "", ""
			}
			e, parens = x.Expr, true
			continue
		case *ast.FunctionCall:
			if x != nil {
				parts, n := ast.NameDots(0).Parts(x.Name, x.NameQuote)
				return "", parts[min(n, len(parts))-1]
			}
		case *ast.CaseExpression:
			return "", "case"
		case *ast.FieldAccessExpression:
			if x != nil && !x.IsCall {
				return "", x.Field
			}
		}
		break
	}
	return "", ""
}

// assignedName returns the name in SELECT name = value.
func assignedName(e ast.Expression) *ast.Identifier {
	if b, ok := e.(*ast.BinaryExpression); ok && b != nil && b.Operator == "=" && !b.Not {
		if id, ok := b.Left.(*ast.Identifier); ok && id != nil && id.Table == "" {
			return id
		}
	}
	return nil
}

// assignment handles SELECT name = value, which SQL Server reads as an alias
// and other dialects as a comparison.
func (t *columnTracer) assignment(scope *lineageScope, id *ast.Identifier, b *ast.BinaryExpression, col *lineageColumn) {
	value := t.expression(b.Right, scope, -1)
	if _, found := t.bare(id, scope, -1); !found {
		col.name, col.value = id.Name, value
	} else if col.value.issue == nil && !col.value.same(value) {
		col.value = lineageValue{issue: lineageIssue("%q = is an alias in SQL Server and a comparison elsewhere", id.Name).at(id.Pos)}
	}
}
