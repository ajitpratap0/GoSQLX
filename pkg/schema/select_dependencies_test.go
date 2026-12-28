// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func TestTraceSelectDependencies(t *testing.T) {
	cat := scopeCatalog()
	cat.Schemas["sales"].Tables["orders"].AddColumn(&schema.Column{Name: "Price"})
	user := gosqlx.QualifiedName{Schema: "public", Table: "users", Name: "id"}
	order := gosqlx.QualifiedName{Schema: "sales", Table: "orders", Name: "id"}
	price := gosqlx.QualifiedName{Schema: "sales", Table: "orders", Name: "Price"}
	resolved := func(cols ...gosqlx.QualifiedName) schema.PredicateDependency {
		return schema.PredicateDependency{Resolved: true, Inputs: cols}
	}
	constant, unknown, byUser := resolved(), schema.PredicateDependency{}, resolved(user)
	filter := resolved(price, user)
	for _, tc := range []struct {
		name     string
		sql      string
		complete bool
		joins    []schema.PredicateDependency
		where    *schema.PredicateDependency
	}{
		{"no clauses", "SELECT id FROM users", true, nil, nil},
		{"constant predicates", "SELECT 1 FROM users u JOIN orders o ON 1=1 WHERE 0=1", true,
			[]schema.PredicateDependency{constant}, &constant},
		{"independent clauses", `SELECT u.id FROM users u
             JOIN sales.orders o ON o.id=u.id AND o.id > 0
             LEFT JOIN users v ON v.id=u.id
             WHERE NOT (o.price < u.id OR o.Price IS NULL)`, true,
			[]schema.PredicateDependency{resolved(order, user), byUser}, &filter},
		{"forward reference", `SELECT 1 FROM users u JOIN orders o ON o.id=v.id
             JOIN users v ON u.id=v.id WHERE u.id > 0`, false,
			[]schema.PredicateDependency{unknown, byUser}, &byUser},
		{"missing column", "SELECT 1 FROM users WHERE id > 0 AND missing=3", false, nil, &unknown},
		{"ambiguous", "SELECT 1 FROM users u JOIN orders o ON u.id=o.id WHERE id>0", false,
			[]schema.PredicateDependency{resolved(user, order)}, &unknown},
		{"alias conflict", "SELECT 42 AS id FROM users WHERE id=42", false, nil, &unknown},
		{"unsupported predicate", "SELECT 1 FROM users WHERE id > 0 AND abs(id)=3", false, nil, &unknown},
		{"unsupported output", "SELECT abs(id) FROM users WHERE id>0", false, nil, &byUser},
		{"unknown table", "SELECT 1 FROM absent a WHERE a.id=1", false, nil, &unknown},
		{"wildcard after binding", "SELECT * FROM users u JOIN orders o ON u.id=o.id WHERE u.id=1", false, nil, nil},
		{"later unsupported join", "SELECT 1 FROM users u JOIN orders o ON u.id=o.id JOIN users v USING(id)", false, nil, nil},
		{"nested query", "SELECT 1 FROM (SELECT id FROM users) u WHERE u.id=1", false, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := gosqlx.Parse(tc.sql)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			before := schema.TraceSelectLineage(tree, cat)
			got := schema.TraceSelectDependencies(tree, cat)
			if !reflect.DeepEqual(got.LineageReport, before) || !reflect.DeepEqual(schema.TraceSelectLineage(tree, cat), before) {
				t.Fatalf("projection report changed: got %+v, want %+v", got.LineageReport, before)
			}
			if got.Complete != tc.complete || !reflect.DeepEqual(got.JoinOn, tc.joins) || !reflect.DeepEqual(got.Where, tc.where) {
				t.Fatalf("got %+v WHERE %+v, want complete=%v ON %+v WHERE %+v", got, got.Where, tc.complete, tc.joins, tc.where)
			}
		})
	}
}

func TestTraceSelectDependenciesTraversalLimit(t *testing.T) {
	cycle := &ast.ParenthesizedExpression{}
	cycle.Expr = cycle
	stmt := &ast.SelectStatement{
		Columns: []ast.Expression{&ast.Identifier{Name: "id"}},
		From:    []ast.TableReference{{Name: "users"}},
		Where:   &ast.BinaryExpression{Left: &ast.Identifier{Name: "id"}, Operator: "=", Right: cycle},
	}
	tree := &ast.AST{Statements: []ast.Statement{stmt}}
	d := schema.TraceSelectDependencies(tree, scopeCatalog())
	if d.Complete || len(d.Diagnostics) != 1 || d.Where == nil || d.Where.Resolved || len(d.Where.Inputs) != 0 {
		t.Fatalf("expected an unresolved WHERE with no partial inputs: %+v, %+v", d, d.Where)
	}
	if len(d.Outputs) != 1 || !d.Outputs[0].Resolved {
		t.Fatalf("predicate failure affected projection: %+v", d.Outputs)
	}
}

func TestTraceSelectDependenciesOwnedInputs(t *testing.T) {
	cat := scopeCatalog()
	tree, err := gosqlx.Parse("SELECT u.id FROM users u JOIN orders o ON u.id=o.id WHERE u.id>0")
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	d := schema.TraceSelectDependencies(tree, cat)
	if !d.Complete || len(d.JoinOn) != 1 || len(d.JoinOn[0].Inputs) != 2 || d.Where == nil ||
		len(d.Where.Inputs) != 1 || len(d.Outputs) != 1 || len(d.Outputs[0].Inputs) != 1 {
		t.Fatalf("missing dependencies: %+v", d)
	}
	d.JoinOn[0].Inputs[0].Name = "changed"
	if d.Where.Inputs[0].Name != "id" || d.Outputs[0].Inputs[0].Name != "id" {
		t.Fatal("predicate inputs alias another clause or output")
	}
	if again := schema.TraceSelectDependencies(tree, cat); !again.Complete || again.JoinOn[0].Inputs[0].Name != "id" {
		t.Fatal("mutating a result changed subsequent calls")
	}
}
