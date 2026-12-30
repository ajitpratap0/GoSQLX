// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func nestedAST(t *testing.T, sql string) *ast.AST {
	t.Helper()
	tree, err := gosqlx.Parse(sql)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	return tree
}

func nestedCatalog() *schema.Catalog {
	cat := scopeCatalog()
	cat.Schemas["sales"].Tables["orders"].AddColumn(&schema.Column{Name: "Price"})
	return cat
}

const nestedSQL = `SELECT d.total + d.total AS x, d.k, d.fixed
 FROM (SELECT o.price + u.id AS total, u.id AS k, 1 AS fixed
       FROM users u JOIN orders o ON o.id=u.id WHERE o.price > 0) d
 JOIN users u ON d.k=u.id WHERE d.total>u.id`

func TestNestedDependencies(t *testing.T) {
	user := gosqlx.QualifiedName{Schema: "public", Table: "users", Name: "id"}
	order := gosqlx.QualifiedName{Schema: "sales", Table: "orders", Name: "id"}
	price := gosqlx.QualifiedName{Schema: "sales", Table: "orders", Name: "Price"}
	tree, c := nestedAST(t, nestedSQL), nestedCatalog()
	r := schema.TraceNestedSelectDependencies(tree, c)
	if !r.Complete || len(r.Diagnostics) != 0 || r.Alias != "" || len(r.Derived) != 1 || len(r.Outputs) != 3 ||
		r.Outputs[0].Name != "x" || r.Outputs[1].Ordinal != 2 || !r.Outputs[2].Resolved || len(r.Outputs[2].Inputs) != 0 {
		t.Fatalf("outer: %+v", r)
	}
	pred := func(p *schema.PredicateDependency, want ...gosqlx.QualifiedName) {
		t.Helper()
		if p == nil || !p.Resolved || !slices.Equal(p.Inputs, want) {
			t.Fatalf("predicate %+v, want %v", p, want)
		}
	}
	d := r.Derived[0]
	if d.Alias != "d" || !d.Complete || len(d.Outputs) != 3 || len(d.JoinOn) != 1 || len(r.JoinOn) != 1 ||
		!slices.Equal(r.Outputs[0].Inputs, []gosqlx.QualifiedName{price, user}) ||
		!slices.Equal(d.Outputs[0].Inputs, r.Outputs[0].Inputs) || !slices.Equal(r.Outputs[1].Inputs, []gosqlx.QualifiedName{user}) {
		t.Fatalf("inner: %+v, outer: %+v", d, r)
	}
	pred(&d.JoinOn[0], order, user)
	pred(d.Where, price)
	pred(&r.JoinOn[0], user)
	pred(r.Where, price, user)
	for _, legacy := range []schema.LineageReport{schema.TraceSelectLineage(tree, c), schema.TraceSelectDependencies(tree, c).LineageReport} {
		if legacy.Complete || len(legacy.Outputs) != 0 || len(legacy.Diagnostics) == 0 {
			t.Fatalf("legacy: %+v", legacy)
		}
	}
}

func TestNestedNames(t *testing.T) {
	c := nestedCatalog()
	r := schema.TraceNestedSelectDependencies(nestedAST(t, `SELECT a."key.x", b.id FROM
 (SELECT a.id AS "key.x" FROM (SELECT id FROM users) a) a
 JOIN (SELECT id FROM orders) b ON a."key.x"=b.id WHERE b.id>0`), c)
	if !r.Complete || len(r.Derived) != 2 || r.Derived[0].Alias != "a" || r.Derived[1].Alias != "b" ||
		len(r.Derived[0].Derived) != 1 || len(r.Outputs) != 2 || r.Outputs[0].Name != "key.x" ||
		len(r.Outputs[0].Inputs) != 1 || len(r.Outputs[1].Inputs) != 1 || len(r.JoinOn) != 1 ||
		r.Outputs[0].Inputs[0].Table != "users" || r.Outputs[1].Inputs[0].Schema != "sales" || len(r.JoinOn[0].Inputs) != 2 {
		t.Fatalf("nested names: %+v", r)
	}
	flat := nestedAST(t, "SELECT id FROM users WHERE id=2")
	if got := schema.TraceNestedSelectDependencies(flat, c); len(got.Derived) != 0 ||
		!reflect.DeepEqual(got.SelectDependencies, schema.TraceSelectDependencies(flat, c)) {
		t.Fatalf("flat: %+v", got)
	}
}

func TestNestedUncertain(t *testing.T) {
	c := nestedCatalog()
	for _, q := range []string{
		"SELECT * FROM (SELECT id FROM users) d",
		"SELECT d.k FROM (SELECT * FROM users) d",
		"SELECT d.k FROM (SELECT id AS k, id AS K FROM users) d",
		"SELECT d.k FROM (SELECT 1 FROM users) d",
		"SELECT d.id FROM (SELECT DISTINCT id FROM users) d",
		"SELECT d.id FROM (SELECT id FROM users UNION ALL SELECT id FROM orders) d",
		"SELECT d.k FROM users u JOIN LATERAL (SELECT u.id AS k) d ON u.id=d.k",
		"SELECT d.k FROM users u JOIN (SELECT u.id AS k) d ON u.id=d.k",
		"SELECT d.id FROM (SELECT id FROM users) d JOIN orders D ON d.id=D.id",
		"WITH x AS (SELECT id FROM users) SELECT d.id FROM (SELECT id FROM x) d",
		"SELECT d.id FROM (SELECT id FROM users) d JOIN orders o USING (id)",
	} {
		r := schema.TraceNestedSelectDependencies(nestedAST(t, q), c)
		if r.Complete || len(r.Diagnostics) == 0 || len(r.Outputs) != 0 || len(r.JoinOn) != 0 || r.Where != nil {
			t.Errorf("%s: %+v", q, r)
		}
	}
	r := schema.TraceNestedSelectDependencies(nestedAST(t, `SELECT d.k, u.id, d.k+d.id FROM
 (SELECT u.id AS k FROM users u) d JOIN orders o ON o.id=v.id
 JOIN users v ON d.k=v.id WHERE d.k+d.bad>0`), c)
	if r.Complete || len(r.Diagnostics) != 4 || len(r.Outputs) != 3 || !r.Outputs[0].Resolved || r.Outputs[1].Resolved ||
		r.Outputs[2].Resolved || len(r.Outputs[2].Inputs) != 0 || r.Where == nil || r.Where.Resolved || len(r.Where.Inputs) != 0 ||
		len(r.JoinOn) != 2 || r.JoinOn[0].Resolved || len(r.JoinOn[0].Inputs) != 0 || !r.JoinOn[1].Resolved {
		t.Fatalf("partial: %+v", r)
	}
	for _, sql := range []string{
		"SELECT id FROM (SELECT id FROM users) d JOIN orders o ON d.id=o.id",
		"SELECT d.k FROM (SELECT id AS k FROM users WHERE bad=1) d",
		"SELECT d.k FROM (SELECT ABS(id) AS k FROM users) d",
	} {
		r := schema.TraceNestedSelectDependencies(nestedAST(t, sql), c)
		if r.Complete || len(r.Diagnostics) == 0 {
			t.Errorf("%s: %+v", sql, r)
		}
	}
}

func TestNestedBounds(t *testing.T) {
	c := nestedCatalog()
	check := func(tree *ast.AST) {
		t.Helper()
		r := schema.TraceNestedSelectDependencies(tree, c)
		if r.Complete || len(r.Diagnostics) == 0 {
			t.Fatalf("accepted malformed or unbounded tree")
		}
	}
	check(nil)
	check(&ast.AST{})
	if r := schema.TraceNestedSelectDependencies(nestedAST(t, "SELECT 1"), nil); r.Complete || len(r.Diagnostics) == 0 {
		t.Fatal("nil catalog")
	}
	wrap := func(s *ast.SelectStatement) *ast.AST { return &ast.AST{Statements: []ast.Statement{s}} }
	check(wrap(nil))
	id := &ast.Identifier{Name: "id"}
	s := &ast.SelectStatement{Columns: []ast.Expression{id}, From: []ast.TableReference{{Alias: "d"}}}
	s.From[0].Subquery = s
	check(wrap(s))
	s = &ast.SelectStatement{Columns: []ast.Expression{id}, From: []ast.TableReference{{Name: "users"}}}
	for level := 2; level <= 200; level++ {
		s = &ast.SelectStatement{Columns: []ast.Expression{id}, From: []ast.TableReference{{Subquery: s, Alias: "d"}}}
		if level == 16 && !schema.TraceNestedSelectDependencies(wrap(s), c).Complete {
			t.Fatal("16 levels should be supported")
		}
		if level == 17 {
			check(wrap(s))
		}
	}
	check(wrap(s))
	check(wrap(&ast.SelectStatement{Columns: make([]ast.Expression, 4096)}))
	child := &ast.SelectStatement{Columns: []ast.Expression{id}, From: []ast.TableReference{{Name: "users"}}}
	check(wrap(&ast.SelectStatement{Columns: []ast.Expression{id}, From: []ast.TableReference{{Subquery: child}}}))
	cycle := &ast.ParenthesizedExpression{}
	cycle.Expr = cycle
	for _, bad := range []ast.Expression{nil, (*ast.Identifier)(nil), cycle} {
		child := &ast.SelectStatement{Columns: []ast.Expression{bad}}
		check(wrap(&ast.SelectStatement{Columns: []ast.Expression{id}, From: []ast.TableReference{{Subquery: child, Alias: "d"}}}))
	}
}

func TestNestedSharedSiblings(t *testing.T) {
	// Both aliases point to the same SELECT, but neither is its ancestor.
	child := &ast.SelectStatement{
		Columns: []ast.Expression{&ast.Identifier{Name: "id"}},
		From:    []ast.TableReference{{Name: "users"}},
	}
	a := &ast.Identifier{Table: "a", Name: "id"}
	b := &ast.Identifier{Table: "b", Name: "id"}
	outer := &ast.SelectStatement{
		Columns: []ast.Expression{a, b},
		From:    []ast.TableReference{{Subquery: child, Alias: "a"}},
		Joins: []ast.JoinClause{{
			Type: "INNER", Right: ast.TableReference{Subquery: child, Alias: "b"},
			Condition: &ast.BinaryExpression{Operator: "=", Left: a, Right: b},
		}},
	}
	r := schema.TraceNestedSelectDependencies(&ast.AST{Statements: []ast.Statement{outer}}, nestedCatalog())
	want := []gosqlx.QualifiedName{{Schema: "public", Table: "users", Name: "id"}}
	if !r.Complete || len(r.Derived) != 2 || r.Derived[0].Alias != "a" || r.Derived[1].Alias != "b" ||
		len(r.Outputs) != 2 || !slices.Equal(r.Outputs[0].Inputs, want) || !slices.Equal(r.Outputs[1].Inputs, want) ||
		len(r.JoinOn) != 1 || !slices.Equal(r.JoinOn[0].Inputs, want) {
		t.Fatalf("shared siblings: %+v", r)
	}
}

func TestNestedExpansionLimit(t *testing.T) {
	// A shared expression tree fits the syntax budget (4,095 nodes), but
	// expanding each reference to its physical input would exceed it.
	var e ast.Expression = &ast.Identifier{Table: "d", Name: "id"}
	for range 11 {
		e = &ast.BinaryExpression{Operator: "+", Left: e, Right: e}
	}
	child := &ast.SelectStatement{Columns: []ast.Expression{&ast.Identifier{Name: "id"}}, From: []ast.TableReference{{Name: "users"}}}
	outer := &ast.SelectStatement{Columns: []ast.Expression{e}, From: []ast.TableReference{{Subquery: child, Alias: "d"}}}
	r := schema.TraceNestedSelectDependencies(&ast.AST{Statements: []ast.Statement{outer}}, nestedCatalog())
	if r.Complete || len(r.Diagnostics) != 1 || len(r.Outputs) != 1 || r.Outputs[0].Resolved || len(r.Outputs[0].Inputs) != 0 {
		t.Fatalf("expansion: %+v", r)
	}

	// For n leaves, n-1 sums and n expanded inputs cost 3n-1 visits.
	// With 1,366 leaves only the final input crosses the 4,096 limit.
	var sum func(int) ast.Expression
	sum = func(n int) ast.Expression {
		if n == 1 {
			return &ast.Identifier{Table: "d", Name: "id"}
		}
		return &ast.BinaryExpression{Operator: "+", Left: sum(n / 2), Right: sum(n - n/2)}
	}
	outer.Columns = []ast.Expression{sum(1365), sum(1366)}
	r = schema.TraceNestedSelectDependencies(&ast.AST{Statements: []ast.Statement{outer}}, nestedCatalog())
	if r.Complete || len(r.Diagnostics) != 1 || len(r.Outputs) != 2 || !r.Outputs[0].Resolved ||
		len(r.Outputs[0].Inputs) != 1 || r.Outputs[1].Resolved || len(r.Outputs[1].Inputs) != 0 {
		t.Fatalf("expansion boundary: %+v", r)
	}
}

func TestNestedOwnership(t *testing.T) {
	tree, c := nestedAST(t, nestedSQL), nestedCatalog()
	want := schema.TraceNestedSelectDependencies(tree, c)
	if !want.Complete {
		t.Fatal(want.Diagnostics)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			r := schema.TraceNestedSelectDependencies(tree, c)
			if !reflect.DeepEqual(r, want) {
				t.Error("result changed")
				return
			}
			r.Outputs[0].Inputs[0].Name = "changed"
			if r.Derived[0].Outputs[0].Inputs[0].Name != "Price" || r.Where.Inputs[0].Name != "Price" {
				t.Error("shared input slice")
			}
		})
	}
	wg.Wait()
	if !reflect.DeepEqual(c, nestedCatalog()) || !reflect.DeepEqual(tree, nestedAST(t, nestedSQL)) {
		t.Error("modified borrowed inputs")
	}
}
