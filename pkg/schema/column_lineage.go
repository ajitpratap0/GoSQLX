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
// Reading a part of a value counts as reading all of it: a field of a struct, an
// array element, or a column that a table function such as FLATTEN returns.
//
// A wildcard adds one output per column in table order (see
// Table.OrderedColumns). When the number or order of the columns behind a
// wildcard is unknown, the later ordinals are too, and the report has no
// Outputs. That includes a join with USING or NATURAL whose joined columns are
// not the first of the left table, because dialects order them differently.
//
// The function assumes that the query is valid. It has no dialect: where
// dialects read a name differently and the answers differ, the output is not
// Resolved and a diagnostic says why. It reads $1 as a bind parameter.
//
// Complete reports that every output is Resolved. The caller keeps tree and cat
// read-only during the call and retains ownership of both.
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
	query := lineageQuery(tree.Statements[0])
	switch query.(type) {
	case *ast.SelectStatement, *ast.SetOperation, *ast.Values, *ast.PipeQuery:
	default:
		return noLineage("expected a query")
	}

	t := columnTracer{catalog: cat, budget: columnLineageBudget, tables: make(map[lineageTable]*lineageRelation)}
	rel := t.query(query, nil, nil)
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
	// composite marks a struct or a row. A computed value does not keep it.
	composite bool
	// dataType is the type of a table column, "" for a computed value.
	dataType string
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
	name   string
	quoted bool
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

// at returns the place of a listed column. It returns -1 when the name fits
// several columns, and false when it fits none.
func (r *lineageRelation) at(name string) (int, bool) {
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
	return i, ok
}

// find looks up a listed column.
func (r *lineageRelation) find(name string) (lineageValue, bool) {
	i, ok := r.at(name)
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
func (t *columnTracer) rename(r *lineageRelation, names []string, quotes []ast.NameQuote, what string) *lineageRelation {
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
		renamed.cols[i].quoted = i < len(quotes) && quotes[i].Part(0)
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
	quoted       bool
	rel          *lineageRelation
}

// differ reports whether some dialect keeps two names apart that are equal
// apart from case: those that fold unquoted names only.
func differ(a string, aQuoted bool, b string, bQuoted bool) bool {
	return aQuoted != bQuoted || aQuoted && a != b
}

func quotedName(id *ast.Identifier) bool { return id.Quotes.Part(0) }

func caseIssue(name string) *ValidationError {
	return lineageIssue("names that differ only in case from %q are the same in some dialects", name)
}

type lineageItem struct {
	busy, done bool
	value      lineageValue
}
