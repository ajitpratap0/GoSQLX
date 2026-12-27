// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"reflect"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func lineageSQL(t *testing.T, cat *schema.Catalog, sql string) schema.LineageReport {
	t.Helper()
	tree, err := gosqlx.Parse(sql)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	return schema.TraceSelectLineage(tree, cat)
}

func TestTraceSelectLineage(t *testing.T) {
	cat := scopeCatalog()
	cat.Schemas["sales"].Tables["orders"].AddColumn(&schema.Column{Name: "Price"})
	r := lineageSQL(t, cat, `SELECT o.price + (u.ID * o.Price) AS k, (u.id) AS k, -o.price/2,
		o.price, 42 FROM USERS AS u LEFT JOIN Orders o ON o.id=u.id WHERE o.id>0`)
	price := gosqlx.QualifiedName{Schema: "sales", Table: "orders", Name: "Price"}
	id := gosqlx.QualifiedName{Schema: "public", Table: "users", Name: "id"}
	want := []schema.LineageOutput{
		{Ordinal: 1, Name: "k", Resolved: true, Inputs: []gosqlx.QualifiedName{price, id}},
		{Ordinal: 2, Name: "k", Resolved: true, Inputs: []gosqlx.QualifiedName{id}},
		{Ordinal: 3, Resolved: true, Inputs: []gosqlx.QualifiedName{price}},
		{Ordinal: 4, Name: "price", Resolved: true, Inputs: []gosqlx.QualifiedName{price}},
		{Ordinal: 5, Resolved: true},
	}
	if !r.Complete || len(r.Diagnostics) != 0 || !reflect.DeepEqual(r.Outputs, want) {
		t.Fatalf("got %+v, want %+v", r, want)
	}
	r = lineageSQL(t, cat, "SELECT (1+2), 'text', NULL, TRUE, -1.5 AS value1")
	if !r.Complete || len(r.Outputs) != 5 {
		t.Fatalf("constants: %+v", r)
	}
	for _, o := range r.Outputs {
		if !o.Resolved || len(o.Inputs) != 0 {
			t.Errorf("constant: %+v", o)
		}
	}
}

func TestTraceSelectLineageQuoted(t *testing.T) {
	cat := schema.NewCatalog()
	cols := []gosqlx.QualifiedName{
		{Schema: "a.b", Table: "c", Name: "d.e"},
		{Schema: "a", Table: "b.c", Name: "d.e"},
	}
	for _, col := range cols {
		s := schema.NewSchema(col.Schema)
		tab := schema.NewTable(col.Table)
		tab.AddColumn(&schema.Column{Name: col.Name})
		s.AddTable(tab)
		cat.AddSchema(s)
	}
	// Both names have the same dotted string. They are distinct dependencies.
	r := lineageSQL(t, cat, `SELECT "u.v"."d.e" + a."b.c"."d.e" AS "x.y"
		FROM "a.b".c AS "u.v" JOIN a."b.c" ON "u.v"."d.e" = a."b.c"."d.e"`)
	if !r.Complete || len(r.Outputs) != 1 || r.Outputs[0].Name != "x.y" || !reflect.DeepEqual(r.Outputs[0].Inputs, cols) {
		t.Fatalf("%+v", r)
	}
}

func TestTraceSelectLineagePartial(t *testing.T) {
	cat := scopeCatalog()
	r := lineageSQL(t, cat, `SELECT u.id, id, o.id + missing AS total, users.id, COUNT(*),
		ROW_NUMBER() OVER (ORDER BY u.id), (SELECT 1), 2
		FROM users u JOIN orders o ON u.id=o.id`)
	if r.Complete || len(r.Diagnostics) < 6 || len(r.Outputs) != 8 || !r.Outputs[0].Resolved ||
		!r.Outputs[7].Resolved || r.Outputs[2].Name != "total" {
		t.Fatalf("mixed certainty: %+v", r)
	}
	for i, o := range r.Outputs[1:7] {
		if o.Resolved || o.Ordinal != i+2 || len(o.Inputs) != 0 {
			t.Errorf("partial dependencies: %+v", o)
		}
	}
	for _, tc := range []struct{ sql, issue string }{
		{"SELECT u.id FROM users u JOIN orders o ON later.id=o.id JOIN users later ON later.id=u.id", "later"},
		{"SELECT id FROM users WHERE missing=1", "missing"},
		{"SELECT id FROM missing", "missing"},
		{"SELECT u.id FROM users u JOIN orders U ON u.id=U.id", "duplicate table alias"},
		{"SELECT public.users.id FROM users JOIN public.users ON users.id=users.id", "repeated"},
	} {
		r := lineageSQL(t, cat, tc.sql)
		if r.Complete || len(r.Diagnostics) == 0 || !strings.Contains(r.Diagnostics[0].Message, tc.issue) {
			t.Errorf("%s: %+v", tc.sql, r)
		}
	}
}

func TestTraceSelectLineageShape(t *testing.T) {
	for _, sql := range []string{
		"SELECT 1, * FROM users", "SELECT u.* FROM users u", "SELECT (f(id)).* FROM users",
		"WITH t AS (SELECT 1) SELECT 1 FROM t", "SELECT 1 UNION SELECT 2",
		"SELECT 1; SELECT 2", "UPDATE users SET id=1", "SELECT id FROM users GROUP BY id",
		"SELECT 1 FROM users, orders", "SELECT 1 FROM users NATURAL JOIN orders",
		"SELECT id FROM users JOIN orders USING(id)", "SELECT 1 FROM (SELECT 1) AS t",
		"SELECT 1 FROM generate_series(1, 3) AS g", "SELECT uid FROM users AS u(uid)",
		"SELECT COLUMNS('id') FROM users", "SELECT DISTINCT id FROM users", "SELECT 1 FROM users ORDER BY id",
	} {
		r := lineageSQL(t, scopeCatalog(), sql)
		if r.Complete || len(r.Diagnostics) == 0 || len(r.Outputs) != 0 {
			t.Errorf("%s: %+v", sql, r)
		}
	}
}

func TestTraceSelectLineageBorrowed(t *testing.T) {
	cat := scopeCatalog()
	tree, err := gosqlx.Parse("SELECT a.id + b.id FROM users a JOIN users b ON a.id=b.id")
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	before := tree.SQL()
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			r := schema.TraceSelectLineage(tree, cat)
			if !r.Complete || len(r.Outputs) != 1 || len(r.Outputs[0].Inputs) != 1 || r.Outputs[0].Inputs[0].Name != "id" {
				t.Errorf("self join: %+v", r)
				return
			}
			r.Outputs[0].Inputs[0].Name = "changed"
		})
	}
	wg.Wait()
	if tree.SQL() != before || len(schema.ValidateQueryScoped(tree, cat)) != 0 {
		t.Fatal("changed caller's tree or catalog")
	}
}

func TestTraceSelectLineageLabels(t *testing.T) {
	name := strings.Clone("id")
	alias := strings.Clone("renamed")
	id := &ast.Identifier{Name: name}
	s := &ast.SelectStatement{From: []ast.TableReference{{Name: "users"}},
		Columns: []ast.Expression{id, &ast.AliasedExpression{Expr: id, Alias: alias}}}
	r := schema.TraceSelectLineage(&ast.AST{Statements: []ast.Statement{s}}, scopeCatalog())
	if !r.Complete || len(r.Outputs) != 2 || r.Outputs[0].Name != name || r.Outputs[1].Name != alias ||
		unsafe.StringData(r.Outputs[0].Name) == unsafe.StringData(name) ||
		unsafe.StringData(r.Outputs[1].Name) == unsafe.StringData(alias) {
		t.Fatalf("labels should be detached from SQL: %+v", r)
	}
}

func TestTraceSelectLineageCatalogGaps(t *testing.T) {
	for _, tc := range []struct{ part, sql string }{
		{"column", "SELECT u.missing FROM users u"},
		{"table", "SELECT 1 FROM public.missing"},
		{"schema", "SELECT id FROM users"},
	} {
		t.Run(tc.part, func(t *testing.T) {
			cat := scopeCatalog()
			switch tc.part {
			case "schema":
				cat.Schemas["public"] = nil
			case "table":
				cat.Schemas["public"].Tables["users"] = nil
			case "column":
				cat.Schemas["public"].Tables["users"].Columns["id"] = nil
			}
			if r := lineageSQL(t, cat, tc.sql); r.Complete || len(r.Diagnostics) == 0 {
				t.Fatalf("expected incomplete lineage: %+v", r)
			}
		})
	}
}

func TestTraceSelectLineageDialectNames(t *testing.T) {
	cat := scopeCatalog()
	cat.Schemas["public"].Tables["users"].AddColumn(&schema.Column{Name: "*"})
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectMySQL, "SELECT u.`*` FROM users u"},
		{keywords.DialectSQLServer, "SELECT [*] FROM users"},
	} {
		tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect)
		if err != nil {
			t.Fatal(err)
		}
		r := schema.TraceSelectLineage(tree, cat)
		ast.ReleaseAST(tree)
		if !r.Complete || len(r.Outputs) != 1 || len(r.Outputs[0].Inputs) != 1 || r.Outputs[0].Inputs[0].Name != "*" {
			t.Errorf("%s: %+v", tc.sql, r)
		}
	}
	for _, sql := range []string{`SELECT "u".* FROM users "u"`, "SELECT untuple(tuple(1, 2)), id FROM users"} {
		if r := lineageSQL(t, cat, sql); r.Complete || len(r.Outputs) > 0 || len(r.Diagnostics) == 0 {
			t.Errorf("unknown output count: %+v", r)
		}
	}
	r := lineageSQL(t, cat, "SELECT 5 AS id, id+1 AS total, users.id FROM users")
	if r.Complete || len(r.Outputs) != 3 || !r.Outputs[0].Resolved || r.Outputs[1].Resolved || !r.Outputs[2].Resolved {
		t.Errorf("dialect-dependent alias reference: %+v", r)
	}
	r = lineageSQL(t, cat, "SELECT id+1 AS id FROM users")
	if !r.Complete || len(r.Outputs) != 1 || !r.Outputs[0].Resolved {
		t.Errorf("own alias: %+v", r)
	}
	r = lineageSQL(t, cat, "SELECT id AS id, id FROM users WHERE id > 0")
	if !r.Complete || len(r.Outputs) != 2 {
		t.Errorf("identity alias: %+v", r)
	}
	r = lineageSQL(t, cat, "SELECT 5 AS id FROM users WHERE id > 0")
	if r.Complete || len(r.Diagnostics) == 0 {
		t.Errorf("predicate alias: %+v", r)
	}
}

func TestTraceSelectLineageMalformed(t *testing.T) {
	cat := scopeCatalog()
	check := func(tree *ast.AST, c *schema.Catalog) {
		t.Helper()
		r := schema.TraceSelectLineage(tree, c)
		if r.Complete || len(r.Diagnostics) == 0 {
			t.Fatalf("expected diagnostic, got %+v", r)
		}
		for _, o := range r.Outputs {
			if o.Resolved || len(o.Inputs) > 0 {
				t.Fatalf("unexpected dependency: %+v", o)
			}
		}
	}
	check(nil, cat)
	check(&ast.AST{}, nil)
	check(&ast.AST{Statements: []ast.Statement{(*ast.SelectStatement)(nil)}}, cat)
	s := &ast.SelectStatement{From: []ast.TableReference{{Name: "users"}}}
	tree := &ast.AST{Statements: []ast.Statement{s}}
	check(tree, cat)
	cycle := &ast.ParenthesizedExpression{}
	cycle.Expr = cycle
	neg := &ast.UnaryExpression{Operator: ast.Minus}
	neg.Expr = neg
	var shared ast.Expression = &ast.LiteralValue{Type: "int", Value: "1"}
	for range 30 {
		shared = &ast.BinaryExpression{Left: shared, Operator: "+", Right: shared}
	}
	var deep ast.Expression = &ast.Identifier{Name: "id"}
	for range 70 {
		deep = &ast.UnaryExpression{Operator: ast.Minus, Expr: deep}
	}
	for range 70 {
		deep = &ast.ParenthesizedExpression{Expr: deep}
	}
	for _, e := range []ast.Expression{
		nil, (*ast.Identifier)(nil), (*ast.LiteralValue)(nil), (*ast.AliasedExpression)(nil),
		(*ast.ParenthesizedExpression)(nil), (*ast.BinaryExpression)(nil), (*ast.UnaryExpression)(nil),
		&ast.Identifier{}, &ast.LiteralValue{Type: "int", Value: "id"}, &ast.LiteralValue{},
		&ast.AliasedExpression{}, cycle, neg, shared, deep, &ast.StarExpression{},
		&ast.BinaryExpression{Operator: "=", Left: shared, Right: shared},
		&ast.BinaryExpression{Operator: "||", Left: shared, Right: shared},
		&ast.BinaryExpression{Operator: "+", Right: shared},
		&ast.BinaryExpression{Operator: "+", Left: &ast.Identifier{Name: "id"}},
		&ast.UnaryExpression{Operator: ast.Prior, Expr: &ast.Identifier{Name: "id"}},
	} {
		s.Columns = []ast.Expression{e}
		check(tree, cat)
	}
	s.Columns = []ast.Expression{&ast.Identifier{Name: "id"}}
	s.TableName = "orders"
	check(tree, cat)
	s.TableName = ""
	s.From[0].Pivot = &ast.PivotClause{}
	check(tree, cat)
	s.From[0].Pivot = nil
	invalid := scopeCatalog()
	invalid.Schemas["public"].Tables["users"].Columns["id"] = nil
	check(tree, invalid)
	tree.NoteLostNameDelimiter(s.Pos)
	check(tree, cat)
}

func TestTraceSelectLineageScopes(t *testing.T) {
	cat := scopeCatalog()
	other := schema.NewTable("Users")
	other.AddColumn(&schema.Column{Name: "ID"})
	cat.Schemas["sales"].AddTable(other)
	r := lineageSQL(t, cat, `SELECT public.users.id, sales.users.id, users.id
		FROM public.users JOIN sales.users ON public.users.id=sales.users.id`)
	if r.Complete || len(r.Diagnostics) != 1 || len(r.Outputs) != 3 || !r.Outputs[0].Resolved ||
		!r.Outputs[1].Resolved || r.Outputs[2].Resolved || len(r.Outputs[2].Inputs) != 0 ||
		len(r.Outputs[0].Inputs) != 1 || len(r.Outputs[1].Inputs) != 1 ||
		r.Outputs[0].Inputs[0].Schema != "public" || r.Outputs[1].Inputs[0].Schema != "sales" {
		t.Fatalf("ambiguous short name: %+v", r)
	}
	cat.DefaultSchema = ""
	r = lineageSQL(t, cat, `SELECT id, 1 FROM users`)
	if r.Complete || len(r.Diagnostics) == 0 || len(r.Outputs) != 2 || r.Outputs[0].Resolved || !r.Outputs[1].Resolved {
		t.Fatalf("ambiguous source: %+v", r)
	}
	other.AddColumn(&schema.Column{Name: "*"})
	r = lineageSQL(t, cat, `SELECT ("*") FROM sales.users WHERE id IS NOT NULL AND id > 0`)
	if !r.Complete || len(r.Outputs) != 1 || r.Outputs[0].Name != "*" ||
		len(r.Outputs[0].Inputs) != 1 || r.Outputs[0].Inputs[0].Name != "*" {
		t.Fatalf("quoted star: %+v", r)
	}
}
