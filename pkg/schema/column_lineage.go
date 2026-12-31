// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// TraceColumnLineage reports the physical columns behind each output of a
// query. Unlike TraceSelectLineage it follows common table expressions
// (recursive ones too), derived and LATERAL tables, VALUES, set operations,
// USING and NATURAL joins, function calls, window functions, CASE, scalar
// subqueries and wildcards.
//
// Inputs lists the columns an output value is computed from. A column that
// only decides which rows exist is not an input: the predicates of ON, WHERE,
// HAVING and QUALIFY, GROUP BY, ORDER BY, and the right side of EXCEPT are
// neither listed nor checked. Clauses inside an expression do count, such as a
// CASE condition, an aggregate FILTER or an OVER clause. COUNT(*) has no inputs.
//
// A wildcard adds one output per column in table order (see
// Table.OrderedColumns). Joined columns of USING and NATURAL come first, as in
// the SQL standard. When the columns behind a wildcard are unknown, the later
// ordinals are too, and the report has no Outputs.
//
// The function assumes that the query is valid. It has no dialect: where
// dialects read a name differently and the answers differ, the output is not
// Resolved and a diagnostic says why. It reads $1 as a bind parameter. Complete reports that every output is
// Resolved. The caller keeps tree and cat read-only during the call and retains
// ownership of both.
func TraceColumnLineage(tree *ast.AST, cat *Catalog) LineageReport {
	if cat == nil || tree == nil || len(tree.Statements) != 1 {
		return noLineage("expected a catalog and one query")
	}
	if _, lost := tree.LostNameDelimiter(); lost {
		return noLineage("lost identifier delimiter")
	}
	for _, owner := range cat.Schemas {
		if owner == nil {
			return noLineage("nil catalog schema")
		}
	}
	switch tree.Statements[0].(type) {
	case *ast.SelectStatement, *ast.SetOperation, *ast.Values:
	default:
		return noLineage("expected a query")
	}

	t := columnTracer{catalog: cat, budget: columnLineageBudget, tables: make(map[lineageTable]*lineageRelation)}
	rel := t.query(tree.Statements[0], nil, nil)
	if rel.star != nil {
		d := *rel.star
		d.Message = "lineage incomplete: " + d.Message
		return LineageReport{Diagnostics: []ValidationError{d}}
	}
	r := LineageReport{Outputs: make([]LineageOutput, len(rel.cols))}
	for i := range rel.cols {
		c := &rel.cols[i]
		out := LineageOutput{Ordinal: i + 1, Name: strings.Clone(c.name), Resolved: c.value.issue == nil}
		if out.Resolved {
			// Columns share their lists while tracing. Results do not.
			out.Inputs = slices.Clone(c.value.inputs)
		} else {
			d := *c.value.issue
			d.Message = fmt.Sprintf("output %d: %s", i+1, d.Message)
			r.Diagnostics = append(r.Diagnostics, d)
		}
		r.Outputs[i] = out
	}
	r.Complete = len(r.Diagnostics) == 0
	return r
}

// The limits stop hand-built cyclic or shared trees. The budget is charged for
// each node, each copied column and each merged input.
const (
	columnLineageBudget = 1 << 20
	columnLineageDepth  = 1000
)

type columnTracer struct {
	catalog *Catalog
	budget  int
	depth   int
	tables  map[lineageTable]*lineageRelation
}

type lineageTable struct {
	owner *Schema
	table *Table
}

// spend charges n steps and reports whether any budget is left.
func (t *columnTracer) spend(n int) bool {
	t.budget -= n + 1
	return t.budget >= 0
}

func lineageIssue(format string, args ...any) *ValidationError {
	return &ValidationError{Severity: "warning", Message: fmt.Sprintf(format, args...)}
}

func lineageLimit() *ValidationError {
	return lineageIssue("query exceeds the lineage traversal limit")
}

func (e *ValidationError) at(pos models.Location) *ValidationError {
	e.Line, e.Column = pos.Line, pos.Column
	return e
}

// lineageValue holds the inputs of one value, each once in first-use order, or
// the reason why they are unknown.
type lineageValue struct {
	inputs []gosqlx.QualifiedName
	issue  *ValidationError
}

// same reports whether both values are known and have the same set of inputs.
func (v lineageValue) same(o lineageValue) bool {
	if v.issue != nil || o.issue != nil || len(v.inputs) != len(o.inputs) {
		return false
	}
	if slices.Equal(v.inputs, o.inputs) {
		return true
	}
	set := make(map[gosqlx.QualifiedName]bool, len(v.inputs))
	for _, in := range v.inputs {
		set[in] = true
	}
	return !slices.ContainsFunc(o.inputs, func(in gosqlx.QualifiedName) bool { return !set[in] })
}

// merge returns the value computed from both v and o.
func (t *columnTracer) merge(v, o lineageValue) lineageValue {
	switch {
	case v.issue != nil:
		return v
	case o.issue != nil:
		return o
	}
	if !t.spend(len(v.inputs) + len(o.inputs)) {
		return lineageValue{issue: lineageLimit()}
	}
	set := lineageSet{tracer: t}
	set.add(v)
	set.add(o)
	return set.lineageValue
}

type lineageSet struct {
	lineageValue
	tracer *columnTracer
	seen   map[gosqlx.QualifiedName]bool
}

func (s *lineageSet) add(v lineageValue) {
	if s.issue != nil {
		return
	}
	if v.issue != nil {
		s.fail(v.issue)
		return
	}
	if !s.tracer.spend(len(v.inputs)) {
		s.fail(lineageLimit())
		return
	}
	for _, in := range v.inputs {
		if !s.seen[in] {
			if s.seen == nil {
				s.seen = make(map[gosqlx.QualifiedName]bool)
			}
			s.seen[in] = true
			s.inputs = append(s.inputs, in)
		}
	}
}

func (s *lineageSet) fail(issue *ValidationError) {
	if s.issue == nil {
		s.issue, s.inputs = issue, nil
	}
}

type lineageColumn struct {
	name string
	// implicit is the name PostgreSQL gives an output without an alias, such
	// as count for COUNT(*). It is used for lookups only.
	implicit string
	value    lineageValue
}

// lineageRelation is the result of a query or of a FROM item.
type lineageRelation struct {
	cols []lineageColumn
	// star says why the number or order of the columns is unknown.
	star *ValidationError
	// unknown says why there can be columns that cols does not list.
	unknown *ValidationError
	// unnamed says which listed column has no name that a lookup could match.
	unnamed *ValidationError
	// open is the value of every column that cols does not list: all columns
	// of UNNEST(x) and the like depend on x.
	open  *lineageValue
	index map[string]int // position in cols by lower-case name, -1 for several
}

func unknownRelation(issue *ValidationError) *lineageRelation {
	return &lineageRelation{star: issue, unknown: issue}
}

// find looks up a listed column.
func (r *lineageRelation) find(name string) (lineageValue, bool) {
	if r.index == nil {
		r.index = make(map[string]int, len(r.cols))
		add := func(name string, i int) {
			if name == "" {
				return
			}
			key := strings.ToLower(name)
			if _, exists := r.index[key]; exists {
				i = -1
			}
			r.index[key] = i
		}
		for i := range r.cols {
			add(r.cols[i].name, i)
		}
		for i := range r.cols {
			// A real name hides an implicit one.
			if c := &r.cols[i]; c.name == "" && c.implicit != "" {
				if at, exists := r.index[strings.ToLower(c.implicit)]; !exists || at < 0 || r.cols[at].name == "" {
					add(c.implicit, i)
				}
			}
		}
	}
	i, ok := r.index[strings.ToLower(name)]
	if !ok {
		return lineageValue{}, false
	}
	if i < 0 {
		return lineageValue{issue: lineageIssue("column %q is ambiguous", name)}, true
	}
	return r.cols[i].value, true
}

// column resolves a column that must come from r.
func (r *lineageRelation) column(name string) (lineageValue, bool) {
	if v, ok := r.find(name); ok {
		return v, true
	}
	if r.open != nil {
		return *r.open, true
	}
	if r.unknown != nil {
		return lineageValue{issue: r.unknown}, true
	}
	if r.unnamed != nil {
		return lineageValue{issue: r.unnamed}, true
	}
	return lineageValue{}, false
}

// row is the value of a whole row of r.
func (t *columnTracer) row(r *lineageRelation) lineageValue {
	if r.unknown != nil {
		return lineageValue{issue: r.unknown}
	}
	set := lineageSet{tracer: t}
	for i := range r.cols {
		set.add(r.cols[i].value)
	}
	if r.open != nil {
		set.add(*r.open)
	}
	return set.lineageValue
}

// concat places the columns of b after those of a.
func (t *columnTracer) concat(a, b *lineageRelation) *lineageRelation {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	if !t.spend(len(a.cols) + len(b.cols)) {
		return unknownRelation(lineageLimit())
	}
	r := &lineageRelation{cols: slices.Concat(a.cols, b.cols), star: a.star, unknown: a.unknown, unnamed: a.unnamed, open: a.open}
	if r.star == nil {
		r.star = b.star
	}
	if r.unknown == nil {
		r.unknown = b.unknown
	}
	if r.unnamed == nil {
		r.unnamed = b.unnamed
	}
	if r.open == nil {
		r.open = b.open
	} else if b.open != nil {
		r.open = nil
		if r.unknown == nil {
			r.unknown = lineageIssue("several table functions can supply this column")
		}
	}
	return r
}

// rename applies a column alias list. A short list names the first columns.
func (t *columnTracer) rename(r *lineageRelation, names []string, what string) *lineageRelation {
	if len(names) == 0 {
		return r
	}
	if r.star != nil {
		return unknownRelation(r.star)
	}
	if len(names) > len(r.cols) {
		return unknownRelation(lineageIssue("%s names %d columns but has %d", what, len(names), len(r.cols)))
	}
	if !t.spend(len(r.cols)) {
		return unknownRelation(lineageLimit())
	}
	renamed := &lineageRelation{cols: slices.Clone(r.cols), unknown: r.unknown, open: r.open}
	for i, name := range names {
		renamed.cols[i].name, renamed.cols[i].implicit = name, ""
	}
	if len(names) < len(r.cols) {
		renamed.unnamed = r.unnamed
	}
	return renamed
}

// lineageScope is the scope of one query block. A lambda adds a scope that
// holds only its parameters.
type lineageScope struct {
	outer   *lineageScope
	env     *lineageCTE
	sources []lineageSource
	rows    *lineageRelation // what bare names and * can see
	stmt    *ast.SelectStatement
	aliases map[string][]int // select items by lower-case alias
	items   []lineageItem
	params  []string
}

type lineageSource struct {
	schema, name string
	rel          *lineageRelation
}

type lineageItem struct {
	busy, done bool
	value      lineageValue
}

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
	}
	return unknownRelation(lineageIssue("unsupported query %T", stmt))
}

func (t *columnTracer) setOperation(s *ast.SetOperation, env *lineageCTE, outer *lineageScope) *lineageRelation {
	left, right := t.query(s.Left, env, outer), t.query(s.Right, env, outer)
	for _, r := range []*lineageRelation{left, right} {
		if r.star != nil {
			return unknownRelation(r.star)
		}
	}
	if len(left.cols) != len(right.cols) {
		return unknownRelation(lineageIssue("the sides of %s have %d and %d columns", s.Operator, len(left.cols), len(right.cols)).at(s.Pos))
	}
	if strings.EqualFold(s.Operator, "EXCEPT") {
		return left // The right side only removes rows.
	}
	r := &lineageRelation{cols: slices.Clone(left.cols), unknown: left.unknown, unnamed: left.unnamed}
	for i := range r.cols {
		r.cols[i].value = t.merge(left.cols[i].value, right.cols[i].value)
	}
	return r
}

func (t *columnTracer) values(v *ast.Values, scope *lineageScope) *lineageRelation {
	r := &lineageRelation{}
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
func (t *columnTracer) cte(name string, env *lineageCTE) (rel *lineageRelation, selves []*lineageCTE) {
	for c := env; c != nil; c = c.outer {
		if !t.spend(0) {
			return unknownRelation(lineageLimit()), nil
		}
		if c.with.Recursive {
			for _, later := range c.with.CTEs[c.at+1:] {
				if later != nil && later.ScalarExpr == nil && strings.EqualFold(later.Name, name) {
					// PostgreSQL sees the later CTE and others an outer table.
					return unknownRelation(lineageIssue("reference to the later CTE %q", name)), selves
				}
			}
		}
		if c.def.ScalarExpr != nil || !strings.EqualFold(c.def.Name, name) {
			continue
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
	return t.rename(t.query(stmt, c, c.scope), c.def.Columns, "CTE "+c.def.Name)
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
			col.name, e = a.Alias, a.Expr
		}
		if all := t.wildcard(e, scope); all != nil {
			// A wildcard that cannot be expanded can still supply names.
			r = t.concat(r, all)
			continue
		}
		if col.name == "" {
			col.name, col.implicit = outputName(e)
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

// joined binds a FROM list and the joins after it. before returns the rows of
// the tables to the left of the list, which LATERAL items can use.
func (t *columnTracer) joined(scope *lineageScope, before func() *lineageRelation, tables []ast.TableReference, joins []ast.JoinClause) *lineageRelation {
	// A comma binds looser than JOIN, so joins apply to the last table only.
	var listed, last *lineageRelation
	visible := func() *lineageRelation { return t.concat(t.concat(before(), listed), last) }
	for i := range tables {
		listed, last = t.concat(listed, last), nil
		last = t.source(scope, visible, &tables[i], false)
	}
	for i := range joins {
		j := &joins[i]
		if i == 0 && len(tables) == 0 {
			last = t.source(scope, visible, &j.Left, false)
		}
		right := t.source(scope, visible, &j.Right, strings.Contains(j.Type, "APPLY"))
		if j.Comma {
			listed, last = t.concat(listed, last), right
			continue
		}
		last = t.join(last, right, j)
	}
	if rows := t.concat(listed, last); rows != nil {
		return rows
	}
	return &lineageRelation{}
}

// join combines two inputs. The columns of USING and NATURAL occur once, first.
func (t *columnTracer) join(left, right *lineageRelation, j *ast.JoinClause) *lineageRelation {
	var keys []string
	for _, e := range j.Using {
		id, ok := e.(*ast.Identifier)
		if !ok || id == nil {
			return unknownRelation(lineageIssue("unsupported USING column").at(j.Pos))
		}
		keys = append(keys, id.Name)
	}
	if strings.Contains(j.Type, "NATURAL") {
		for _, r := range []*lineageRelation{left, right} {
			if r.unknown != nil || r.open != nil {
				return unknownRelation(lineageIssue("NATURAL JOIN with a table whose columns are unknown").at(j.Pos))
			}
		}
		for i := range left.cols {
			if name := left.cols[i].name; name != "" {
				if _, ok := right.find(name); ok {
					keys = append(keys, name)
				}
			}
		}
	}

	r := &lineageRelation{}
	if len(keys) == 0 {
		r = t.concat(left, right)
	} else {
		merged := make(map[string]bool, len(keys))
		for _, key := range keys {
			merged[strings.ToLower(key)] = true
			value := func(r *lineageRelation) lineageValue {
				v, ok := r.column(key)
				if !ok {
					v.issue = lineageIssue("USING column %q does not exist in both inputs", key).at(j.Pos)
				}
				return v
			}
			// An outer join takes the value of the side that keeps its rows.
			col := lineageColumn{name: key}
			switch {
			case strings.Contains(j.Type, "FULL"):
				col.value = t.merge(value(left), value(right))
			case strings.Contains(j.Type, "RIGHT"):
				col.value = value(right)
			default:
				col.value = value(left)
			}
			r.cols = append(r.cols, col)
		}
		rest := func(r *lineageRelation) *lineageRelation {
			c := *r
			c.index = nil
			c.cols = slices.DeleteFunc(slices.Clone(r.cols), func(col lineageColumn) bool {
				return merged[strings.ToLower(col.name)]
			})
			return &c
		}
		r = t.concat(r, t.concat(rest(left), rest(right)))
	}
	if kind := strings.ToUpper(j.Type + " " + j.Strictness); r.star == nil && (strings.Contains(kind, "SEMI") || strings.Contains(kind, "ANTI")) {
		c := *r
		c.star = lineageIssue("dialects differ on the columns of a SEMI or ANTI JOIN").at(j.Pos)
		return &c
	}
	return r
}

// source binds one FROM item and adds its name to scope.
func (t *columnTracer) source(scope *lineageScope, visible func() *lineageRelation, ref *ast.TableReference, lateral bool) *lineageRelation {
	if !t.spend(0) {
		return unknownRelation(lineageLimit())
	}
	if g := ast.TableRefJoinGroup(ref); g != nil {
		t.depth++
		defer func() { t.depth-- }()
		if t.depth > columnLineageDepth {
			return unknownRelation(lineageLimit())
		}
		return t.joined(scope, visible, g.Tables, g.Joins)
	}
	// Only a LATERAL item sees the tables before it.
	inner := scope.outer
	if lateral || ref.Lateral || ref.TableFunc != nil {
		n := len(scope.sources)
		inner = &lineageScope{outer: scope.outer, env: scope.env, sources: scope.sources[:n:n], rows: visible()}
	}

	src := lineageSource{name: ref.Alias}
	m := ref.Modifiers
	what := ref.Alias
	if what == "" {
		what = ref.Name
	}
	switch {
	case ref.Pivot != nil || ref.Unpivot != nil || ref.MatchRecognize != nil:
		src.rel = unknownRelation(lineageIssue("unsupported PIVOT, UNPIVOT or MATCH_RECOGNIZE of %q", what))
	case ref.Subquery != nil:
		src.rel = t.query(ref.Subquery, scope.env, inner)
	case ref.SetSubquery != nil:
		src.rel = t.query(ref.SetSubquery, scope.env, inner)
	case m != nil && m.Values != nil:
		src.rel = t.values(m.Values, &lineageScope{outer: inner, env: scope.env})
	case ref.TableFunc != nil:
		if src.name == "" {
			src.name = ref.Name
		}
		src.rel = t.tableFunction(ref, inner)
	case ref.Name == "" || ref.Stage || m != nil && (len(m.RowsFrom) != 0 || m.DBLink != "" || m.ForPath):
		src.rel = unknownRelation(lineageIssue("unsupported FROM item %q", what))
	default:
		src.schema, src.name, src.rel = t.table(ref, scope.env)
		if ref.Alias != "" {
			src.schema, src.name = "", ref.Alias
		}
	}
	if ref.ColumnAliases != nil && ref.TableFunc == nil {
		src.rel = t.rename(src.rel, ref.ColumnAliases.Names, "the alias "+what)
	}
	if src.name != "" {
		scope.sources = append(scope.sources, src)
	}
	return src.rel
}

// table resolves a name to a CTE or a catalog table.
func (t *columnTracer) table(ref *ast.TableReference, env *lineageCTE) (schema, name string, rel *lineageRelation) {
	parts, n := ref.NameDots().Parts(ref.Name, ref.NameQuote)
	if n == 3 && t.catalog.Name != "" && strings.EqualFold(parts[0], t.catalog.Name) {
		parts[0], parts[1], n = parts[1], parts[2], 2
	}
	var owner *Schema
	var table *Table
	switch n {
	case 1:
		name = parts[0]
		rel, selves := t.cte(name, env)
		if rel == nil {
			var err error
			if owner, table, err = t.catalog.ResolveTable(name); err != nil {
				rel = unknownRelation(&ValidationError{Severity: "error", Message: err.Error()})
			}
		}
		for _, c := range selves {
			c.hides = c.hides || rel != nil || table != nil
		}
		if rel != nil {
			return "", name, rel
		}
		if table == nil && strings.EqualFold(name, "dual") {
			return "", name, &lineageRelation{star: lineageIssue("wildcard over DUAL")}
		}
	case 2:
		schema, name = parts[0], parts[1]
		if owner, _ = t.catalog.GetSchema(schema); owner != nil {
			table, _ = owner.GetTable(name)
		}
	default:
		// The parts beyond the third are not known. No column can name them.
		return "", "", unknownRelation(lineageIssue("unsupported name %q in FROM", ref.Name))
	}
	if table == nil {
		return schema, name, unknownRelation(&ValidationError{Severity: "error", Message: fmt.Sprintf("table %q does not exist in schema", ref.Name)})
	}
	return owner.Name, name, t.physical(owner, table)
}

func (t *columnTracer) physical(owner *Schema, table *Table) *lineageRelation {
	key := lineageTable{owner, table}
	if r := t.tables[key]; r != nil {
		return r
	}
	if !t.spend(len(table.Columns)) {
		return unknownRelation(lineageLimit())
	}
	r := &lineageRelation{}
	cols, ordered := table.OrderedColumns()
	if !ordered {
		r.star = lineageIssue("the catalog does not know the column order of table %q", table.Name)
		for _, col := range table.Columns {
			cols = append(cols, col)
		}
	}
	for _, col := range cols {
		if col == nil || col.Name == "" || table.Name == "" {
			r = unknownRelation(lineageIssue("the catalog has an invalid column in table %q", table.Name))
			break
		}
		input := gosqlx.QualifiedName{Schema: owner.Name, Table: table.Name, Name: col.Name}
		r.cols = append(r.cols, lineageColumn{name: col.Name, value: lineageValue{inputs: []gosqlx.QualifiedName{input}}})
	}
	if len(cols) == 0 {
		r = unknownRelation(lineageIssue("the catalog has no columns for table %q", table.Name))
	}
	t.tables[key] = r
	return r
}

// expandingFunctions are the built-in table functions whose rows come from
// their arguments alone. Any other function can read tables.
var expandingFunctions = map[string]bool{
	"unnest": true, "generate_series": true, "generate_subscripts": true, "numbers": true, "flatten": true, "explode": true, "posexplode": true,
	"json_each": true, "json_each_text": true, "jsonb_each": true, "jsonb_each_text": true, "json_tree": true, "jsonb_tree": true,
	"json_array_elements": true, "json_array_elements_text": true, "jsonb_array_elements": true, "jsonb_array_elements_text": true,
	"json_object_keys": true, "jsonb_object_keys": true, "json_to_record": true, "json_to_recordset": true, "jsonb_to_record": true,
	"jsonb_to_recordset": true, "jsonb_path_query": true, "json_table": true, "openjson": true, "string_split": true, "split_to_table": true,
	"strtok_split_to_table": true, "string_to_table": true, "regexp_split_to_table": true, "regexp_matches": true,
}

func (t *columnTracer) tableFunction(ref *ast.TableReference, scope *lineageScope) *lineageRelation {
	f := ref.TableFunc
	if strings.EqualFold(f.Name, "TABLE") && len(f.Arguments) == 1 {
		if call, ok := f.Arguments[0].(*ast.FunctionCall); ok && call != nil {
			f = call
		}
	}
	name := strings.ToLower(f.Name)
	if !expandingFunctions[name] {
		return unknownRelation(lineageIssue("the columns of table function %s are unknown", f.Name).at(f.Pos))
	}
	value := t.expression(f, scope, -1)
	if name == "generate_series" && !ref.WithOrdinality && (ref.ColumnAliases == nil || len(ref.ColumnAliases.Names) == 1) {
		column := f.Name
		if ref.ColumnAliases != nil {
			column = ref.ColumnAliases.Names[0]
		} else if ref.Alias != "" {
			column = ref.Alias
		}
		return &lineageRelation{cols: []lineageColumn{{name: column, value: value}}}
	}
	r := &lineageRelation{open: &value, star: lineageIssue("wildcard over table function %s", f.Name).at(f.Pos)}
	if ref.ColumnAliases != nil {
		for _, column := range ref.ColumnAliases.Names {
			r.cols = append(r.cols, lineageColumn{name: column, value: value})
		}
	}
	if m := ref.Modifiers; m != nil && m.WithOffset != nil {
		column := m.WithOffset.Alias
		if column == "" {
			column = "offset"
		}
		r.cols = append(r.cols, lineageColumn{name: column, value: value})
	}
	return r
}

// arrayJoin adds the aliases of a ClickHouse ARRAY JOIN. Without an alias the
// elements replace the array under its own name.
func (t *columnTracer) arrayJoin(scope *lineageScope, a *ast.ArrayJoinClause) {
	added := &lineageRelation{}
	for _, e := range a.Elements {
		if e.Alias != "" {
			added.cols = append(added.cols, lineageColumn{name: e.Alias, value: t.expression(e.Expr, scope, -1)})
		}
	}
	if len(added.cols) != 0 {
		added.star = lineageIssue("wildcard over ARRAY JOIN").at(a.Pos)
		scope.rows = t.concat(scope.rows, added)
	}
}
