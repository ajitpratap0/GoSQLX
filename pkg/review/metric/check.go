// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package metric checks whether a single equijoin can repeat a SUM measure
// when the author intends to count each left-side key once.
package metric

import (
	"errors"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Result is about join multiplicity only. Unique does not imply that
// every parent has a matching child.
type Result struct {
	State    string   `json:"state"`
	Detail   string   `json:"detail"`
	JoinKeys []string `json:"join_keys,omitempty"`
	Example  *Example `json:"illustration,omitempty"`
}

// Example is an arithmetic illustration, independent of actual table data.
type Example struct {
	Amounts  []int `json:"parent_amounts"`
	Matches  []int `json:"matches_per_parent"`
	Once     int   `json:"once_per_parent"`
	Joined   int   `json:"joined_sum"`
	Distinct int   `json:"distinct_sum"`
}

func illustration() *Example {
	e := &Example{Amounts: []int{100, 100}, Matches: []int{2, 1}}
	seen := map[int]bool{}
	for i, v := range e.Amounts {
		e.Once += v
		e.Joined += v * e.Matches[i]
		if !seen[v] {
			e.Distinct += v
			seen[v] = true
		}
	}
	return e
}

func source(cat *schema.Catalog, ref ast.TableReference) (string, *schema.Table) {
	owner, name, qualified := strings.Cut(ref.Name, ".")
	if !qualified {
		owner, name = cat.DefaultSchema, ref.Name
	}
	s, ok := cat.GetSchema(owner)
	if !ok || s == nil || ref.NameQuote != 0 || ref.AliasQuote != 0 {
		return "", nil
	}
	t, ok := s.GetTable(name)
	if !ok || t == nil {
		return "", nil
	}
	if ref.Alias != "" {
		name = ref.Alias
	}
	return strings.ToLower(name), t
}

type columns map[string]bool

func unique(t *schema.Table, c columns, grain bool) bool {
	covered := func(key []string) bool {
		if len(key) == 0 || (grain && len(key) != len(c)) {
			return false
		}
		for _, k := range key {
			col, ok := t.GetColumn(k)
			if !ok || col == nil || (grain && col.Nullable) || !c[strings.ToLower(k)] {
				return false
			}
		}
		return true
	}
	if covered(t.PrimaryKey) {
		return true
	}
	for _, idx := range t.Indexes {
		if idx.Unique && covered(idx.Columns) {
			return true
		}
	}
	return false
}

func identifier(e ast.Expression) (string, string) {
	id, ok := e.(*ast.Identifier)
	if !ok || id.Quoted || id.Quotes != 0 {
		return "", ""
	}
	return strings.ToLower(id.Table), strings.ToLower(id.Name)
}

type join struct {
	left, right       string
	parents, children columns
	parent, child     *schema.Table
	keys              []string
}

func (j *join) collect(e ast.Expression) bool {
	op, ok := e.(*ast.BinaryExpression)
	if !ok || op.Not {
		return false
	}
	if strings.EqualFold(op.Operator, "AND") {
		return j.collect(op.Left) && j.collect(op.Right)
	}
	if op.Operator != "=" {
		return false
	}
	a, x := identifier(op.Left)
	b, y := identifier(op.Right)
	if a == j.right {
		a, b, x, y = b, a, y, x
	}
	if a != j.left || b != j.right {
		return false
	}
	lhs, lok := j.parent.GetColumn(x)
	rhs, rok := j.child.GetColumn(y)
	if !lok || !rok || lhs == nil || rhs == nil || !strings.EqualFold(lhs.DataType, rhs.DataType) {
		return false
	}
	// Cross-domain conversions and collation rules can turn two distinct
	// stored values into equal operands. Only compare like integer keys.
	switch strings.ToUpper(lhs.DataType) {
	case "SMALLINT", "INTEGER", "INT", "BIGINT":
	default:
		return false
	}
	j.parents[x], j.children[y] = true, true
	j.keys = append(j.keys, a+"."+x+" = "+b+"."+y)
	return true
}

func unknown(reason string) (Result, error) { return Result{State: "incomplete", Detail: reason}, nil }

// Check requires an explicit, comma-separated grain such as o.tenant,o.id.
// It analyzes a plain SUM over one INNER or LEFT JOIN with equality predicates.
func Check(query, grain string, cat *schema.Catalog) (Result, error) {
	if cat == nil || strings.TrimSpace(grain) == "" {
		return Result{}, errors.New("catalog and grain required")
	}
	tree, err := gosqlx.Parse(query)
	if err != nil {
		return Result{}, errors.New("invalid metric SQL")
	}
	defer ast.ReleaseAST(tree)
	if _, lost := tree.LostNameDelimiter(); lost || len(tree.Statements) != 1 {
		return unknown("expected one unambiguous SELECT")
	}
	s, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok || len(s.Columns) != 1 || len(s.From) != 1 || len(s.Joins) != 1 || s.Where != nil {
		return unknown("expected one SUM and one unfiltered join")
	}
	expr := s.Columns[0]
	if alias, ok := expr.(*ast.AliasedExpression); ok {
		expr = alias.Expr
	}
	fn, ok := expr.(*ast.FunctionCall)
	if !ok || !strings.EqualFold(fn.Name, "SUM") || fn.NameQuote != 0 || len(fn.Arguments) != 1 || fn.Over != nil || fn.Filter != nil || len(fn.Parameters)+len(fn.OrderBy)+len(fn.WithinGroup) > 0 || fn.NullTreatment != "" || fn.Extras != nil {
		return unknown("unsupported aggregate")
	}
	edge := s.Joins[0]
	if edge.Type != "INNER" && edge.Type != "LEFT" {
		return unknown("expected INNER or LEFT JOIN")
	}
	// Reuse the scoped binder on the measure and the original FROM and ON.
	// The shallow view borrows everything from tree and is never pooled.
	view := *s
	view.Columns = fn.Arguments
	deps := schema.TraceSelectDependencies(&ast.AST{Statements: []ast.Statement{&view}}, cat)
	if !deps.Complete {
		return unknown("incomplete measure or join bindings")
	}
	left, parent := source(cat, s.From[0])
	right, child := source(cat, edge.Right)
	qualifier, name := identifier(fn.Arguments[0])
	if parent == nil || child == nil || left == right || qualifier != left {
		return unknown("expected a qualified measure on the left table")
	}
	col, ok := parent.GetColumn(name)
	if !ok || col == nil {
		return unknown("missing measure")
	}
	typ, _, _ := strings.Cut(strings.ToUpper(col.DataType), "(")
	switch strings.TrimSpace(typ) {
	case "INT", "INTEGER", "BIGINT", "SMALLINT", "DECIMAL", "NUMERIC", "REAL", "FLOAT", "DOUBLE", "DOUBLE PRECISION":
	default:
		return unknown("expected a numeric measure")
	}
	key := columns{}
	for _, v := range strings.Split(grain, ",") {
		a, k, found := strings.Cut(strings.ToLower(strings.TrimSpace(v)), ".")
		if !found || a != left || key[k] {
			return unknown("grain must list distinct qualified left columns")
		}
		key[k] = true
	}
	if !unique(parent, key, true) {
		return unknown("grain must be a complete non-null primary or unique key")
	}
	j := join{left: left, right: right, parents: columns{}, children: columns{}, parent: parent, child: child}
	if !j.collect(edge.Condition) {
		return unknown("expected cross-table equality on matching integer types")
	}
	for k := range key {
		if !j.parents[k] {
			return unknown("join does not cover the declared grain")
		}
	}
	r := Result{JoinKeys: j.keys}
	one := unique(child, j.children, false)
	uniqueMeasure := unique(parent, columns{name: true}, false)
	switch {
	case fn.Distinct && uniqueMeasure:
		r.State = "distinct_key"
		r.Detail = "The measure is a unique key. Equal non-null amounts cannot belong to different parents."
	case fn.Distinct:
		r.State = "distinct_values"
		r.Detail = "SUM(DISTINCT) counts different amounts. Two parents with equal amounts can collapse into one."
		if !one {
			r.Example = illustration()
		}
	case one:
		r.State = "unique"
		r.Detail = "The equality covers a unique key on the right. Each parent can match at most one row."
	default:
		r.State = "risk"
		r.Detail = "No right-side unique key bounds the matches. A parent may contribute multiple times. Check whether an existence check or pre-aggregation matches the intended metric."
		if !uniqueMeasure {
			r.Example = illustration()
		}
	}
	return r, nil
}
