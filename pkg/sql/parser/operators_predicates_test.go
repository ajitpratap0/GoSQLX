// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// parsePredicateCase parses sql in the dialect and returns the AST (released by the
// caller's t.Cleanup).
func parsePredicateCase(t *testing.T, sql string, d keywords.SQLDialect) *ast.AST {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, d)
	if err != nil {
		t.Fatalf("parse %q (%s): %v", sql, d, err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	return tree
}

// TestPredicateRoundTrip pins that the predicates and operators added for the
// UAT findings parse and render back unchanged (or in the stated canonical
// form), and that the rendered SQL parses again to the same text.
func TestPredicateRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		want    string // SQL() output; sql itself when empty
	}{
		// "::" binds tighter than any binary operator.
		{"cast jsonb contains", keywords.DialectPostgreSQL, `SELECT * FROM p WHERE metadata @> '{}'::jsonb`,
			`SELECT * FROM p WHERE metadata @> CAST('{}' AS jsonb)`},
		{"cast chain jsonb contains", keywords.DialectPostgreSQL, `SELECT * FROM p WHERE metadata @> '{}'::text::jsonb`,
			`SELECT * FROM p WHERE metadata @> CAST(CAST('{}' AS text) AS jsonb)`},
		{"cast json arrow", keywords.DialectPostgreSQL, `SELECT a -> 'x'::text, a ->> b::int`,
			`SELECT a -> CAST('x' AS text), a ->> CAST(b AS int)`},
		{"cast under unary minus", keywords.DialectPostgreSQL, `SELECT -z::int`, `SELECT -CAST(z AS int)`},
		{"cast generic json arrow", keywords.DialectGeneric, `SELECT a -> b::int`, `SELECT a -> CAST(b AS int)`},
		{"cast arithmetic", keywords.DialectPostgreSQL, `SELECT a::int + b::int * c::int`,
			`SELECT CAST(a AS int) + CAST(b AS int) * CAST(c AS int)`},
		{"cast array operator", keywords.DialectPostgreSQL, `SELECT * FROM t WHERE tags && ARRAY['a']::text[]`,
			`SELECT * FROM t WHERE tags && CAST(ARRAY['a'] AS text[])`},

		// BETWEEN SYMMETRIC / ASYMMETRIC.
		{"between symmetric", keywords.DialectPostgreSQL, `SELECT 1 WHERE 3 BETWEEN SYMMETRIC 5 AND 1`, ""},
		{"not between asymmetric", keywords.DialectPostgreSQL, `SELECT 1 WHERE 3 NOT BETWEEN ASYMMETRIC 5 AND 1`, ""},
		{"between symmetric generic", keywords.DialectGeneric, `SELECT 1 WHERE a BETWEEN SYMMETRIC 2 AND 1`, ""},
		{"between symmetric lower", keywords.DialectPostgreSQL, `SELECT 1 WHERE a BETWEEN symmetric 2 AND 1`,
			`SELECT 1 WHERE a BETWEEN SYMMETRIC 2 AND 1`},
		{"between symmetric column", keywords.DialectPostgreSQL, `SELECT 1 FROM t WHERE a BETWEEN symmetric AND c`, ""},

		// WHERE CURRENT OF.
		{"update current of", keywords.DialectPostgreSQL, `UPDATE t SET a = 1 WHERE CURRENT OF cur`, ""},
		{"delete current of", keywords.DialectPostgreSQL, `DELETE FROM t WHERE CURRENT OF cur`, ""},
		{"delete current of quoted", keywords.DialectPostgreSQL, `DELETE FROM t WHERE CURRENT OF "My Cursor"`, ""},
		{"update current of global", keywords.DialectSQLServer, `UPDATE t SET a = 1 WHERE CURRENT OF GLOBAL cur`, ""},
		{"delete current of oracle", keywords.DialectOracle, `DELETE FROM t WHERE CURRENT OF cur`, ""},

		// MySQL MEMBER OF.
		{"member of", keywords.DialectMySQL, `SELECT 1 WHERE 'x' MEMBER OF ('["x"]')`, ""},
		{"member of no space", keywords.DialectMySQL, `SELECT 1 WHERE 17 MEMBER OF(j)`, `SELECT 1 WHERE 17 MEMBER OF (j)`},
		{"member of and", keywords.DialectMySQL, `SELECT * FROM t WHERE 1 MEMBER OF (a) AND b = 2`, ""},

		// Quantified comparisons over lists and VALUES.
		{"oracle any list", keywords.DialectOracle, `SELECT * FROM t WHERE x = ANY (1, 2, 3)`, ""},
		{"oracle all list", keywords.DialectOracle, `SELECT * FROM t WHERE x > ALL (1, 2)`, ""},
		{"oracle some tuples", keywords.DialectOracle, `SELECT * FROM t WHERE (a, b) = SOME ((1, 2), (3, 4))`, ""},
		{"mysql any values row", keywords.DialectMySQL, `SELECT * FROM t WHERE x = ANY (VALUES ROW(1), ROW(2))`, ""},
		{"in values", keywords.DialectPostgreSQL, `SELECT 1 WHERE x IN (VALUES (1), (2))`, ""},
		{"any values", keywords.DialectPostgreSQL, `SELECT 1 WHERE x = ANY (VALUES (1), (2))`, ""},

		// ClickHouse IN forms.
		{"clickhouse in array", keywords.DialectClickHouse, `SELECT 1 FROM t WHERE a IN [1, 2, 3]`, ""},
		{"clickhouse not in array", keywords.DialectClickHouse, `SELECT 1 FROM t WHERE a NOT IN [1, 2]`, ""},
		{"clickhouse in tuple fn", keywords.DialectClickHouse, `SELECT 1 FROM t WHERE a IN tuple(1, 2, 3)`, ""},
		{"clickhouse in param", keywords.DialectClickHouse, `SELECT 1 FROM t WHERE c IN {c:Array(String)}`, ""},
		{"clickhouse global in param", keywords.DialectClickHouse, `SELECT 1 FROM t WHERE c GLOBAL IN {p:Array(String)}`, ""},
		{"clickhouse global not in param", keywords.DialectClickHouse, `SELECT 1 FROM t WHERE c GLOBAL NOT IN {p:Array(String)}`, ""},
		{"clickhouse in set name", keywords.DialectClickHouse, `SELECT 1 FROM t WHERE c IN my_set`, ""},

		// IS NAN / INFINITE / JSON.
		{"oracle is nan", keywords.DialectOracle, `SELECT 1 FROM t WHERE x IS NAN`, ""},
		{"oracle is not infinite", keywords.DialectOracle, `SELECT 1 FROM t WHERE x IS NOT INFINITE`, ""},
		{"oracle is json", keywords.DialectOracle, `SELECT 1 FROM t WHERE x IS JSON`, ""},
		{"oracle is not json object", keywords.DialectOracle, `SELECT 1 FROM t WHERE x IS NOT JSON OBJECT`, ""},
		{"oracle is json options", keywords.DialectOracle,
			`SELECT 1 FROM t WHERE x IS JSON STRICT ALLOW SCALARS WITH UNIQUE KEYS`, ""},
		{"pg is json", keywords.DialectPostgreSQL, `SELECT 1 WHERE x IS JSON`, ""},
		{"pg is not json array", keywords.DialectPostgreSQL, `SELECT 1 WHERE x IS NOT JSON ARRAY`, ""},
		{"pg is json unique keys", keywords.DialectPostgreSQL, `SELECT 1 WHERE x IS JSON OBJECT WITH UNIQUE KEYS`, ""},
		{"pg is json without unique", keywords.DialectPostgreSQL, `SELECT 1 WHERE x IS JSON WITHOUT UNIQUE`, ""},
		{"pg is json and", keywords.DialectPostgreSQL, `SELECT 1 WHERE x IS JSON AND y > 1`, ""},
		{"is json lower", keywords.DialectPostgreSQL, `SELECT 1 WHERE x is not json scalar`, `SELECT 1 WHERE x IS NOT JSON SCALAR`},

		// OVERLAPS and OPERATOR().
		{"overlaps", keywords.DialectPostgreSQL, `SELECT 1 WHERE (a, b) OVERLAPS (c, d)`, ""},
		{"overlaps dates", keywords.DialectPostgreSQL,
			`SELECT 1 WHERE (DATE '2020-01-01', DATE '2020-02-01') OVERLAPS (DATE '2020-01-15', DATE '2020-03-01')`, ""},
		{"operator qualified", keywords.DialectPostgreSQL, `SELECT 1 + 2 OPERATOR(pg_catalog.+) 3`, ""},
		{"operator comparison", keywords.DialectPostgreSQL, `SELECT a OPERATOR(pg_catalog.=) b FROM t`, ""},
		{"operator unqualified", keywords.DialectPostgreSQL, `SELECT a OPERATOR(<->) b FROM t`, ""},
		{"operator two-token", keywords.DialectPostgreSQL, `SELECT a OPERATOR(public.<=) b FROM t`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if want == "" {
				want = tc.sql
			}
			tree := parsePredicateCase(t, tc.sql, tc.dialect)
			got := tree.SQL()
			if got != want {
				t.Fatalf("SQL() = %s\nwant      %s", got, want)
			}
			again := parsePredicateCase(t, got, tc.dialect)
			if got2 := again.SQL(); got2 != got {
				t.Errorf("re-parse changed the text: %s -> %s", got, got2)
			}
		})
	}
}

// TestCastPrecedenceShape pins the AST shape: "::" is applied to its operand
// before any binary operator, so the comparison or JSON operator is the root.
func TestCastPrecedenceShape(t *testing.T) {
	tree := parsePredicateCase(t, `SELECT * FROM p WHERE metadata @> '{}'::jsonb`, keywords.DialectPostgreSQL)
	stmt, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("expected SELECT, got %T", tree.Statements[0])
	}
	bin, ok := stmt.Where.(*ast.BinaryExpression)
	if !ok || bin.Operator != "@>" {
		t.Fatalf("expected @> at the root, got %#v", stmt.Where)
	}
	if _, ok := bin.Right.(*ast.CastExpression); !ok {
		t.Errorf("expected the cast on the right operand, got %T", bin.Right)
	}

	tree = parsePredicateCase(t, `SELECT -z::int`, keywords.DialectPostgreSQL)
	stmt, ok = tree.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("expected SELECT, got %T", tree.Statements[0])
	}
	un, ok := stmt.Columns[0].(*ast.UnaryExpression)
	if !ok {
		t.Fatalf("expected unary minus at the root, got %T", stmt.Columns[0])
	}
	if _, ok := un.Expr.(*ast.CastExpression); !ok {
		t.Errorf("expected the cast inside the unary minus, got %T", un.Expr)
	}
}

// TestPredicateNodes pins the AST nodes of the new predicates.
func TestPredicateNodes(t *testing.T) {
	t.Run("between symmetry", func(t *testing.T) {
		tree := parsePredicateCase(t, `SELECT 1 WHERE 3 NOT BETWEEN SYMMETRIC 5 AND 1`, keywords.DialectPostgreSQL)
		stmt, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok {
			t.Fatalf("expected SELECT, got %T", tree.Statements[0])
		}
		b, ok := stmt.Where.(*ast.BetweenExpression)
		if !ok || !b.Not || b.Symmetry != "SYMMETRIC" {
			t.Fatalf("unexpected BETWEEN node: %#v", stmt.Where)
		}
	})
	t.Run("current of", func(t *testing.T) {
		tree := parsePredicateCase(t, `DELETE FROM t WHERE CURRENT OF cur`, keywords.DialectPostgreSQL)
		del, ok := tree.Statements[0].(*ast.DeleteStatement)
		if !ok {
			t.Fatalf("expected DELETE, got %T", tree.Statements[0])
		}
		c, ok := del.Where.(*ast.CurrentOfExpression)
		if !ok || c.Cursor != "cur" || c.Global {
			t.Fatalf("unexpected WHERE node: %#v", del.Where)
		}
	})
	t.Run("any list", func(t *testing.T) {
		tree := parsePredicateCase(t, `SELECT * FROM t WHERE x = ANY (1, 2, 3)`, keywords.DialectOracle)
		stmt, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok {
			t.Fatalf("expected SELECT, got %T", tree.Statements[0])
		}
		a, ok := stmt.Where.(*ast.AnyAllExpression)
		if !ok || len(a.List) != 3 || a.Array != nil || a.Quantifier != "ANY" {
			t.Fatalf("unexpected quantified node: %#v", stmt.Where)
		}
	})
	t.Run("in bare clickhouse", func(t *testing.T) {
		tree := parsePredicateCase(t, `SELECT 1 FROM t WHERE c GLOBAL IN {p:Array(String)}`, keywords.DialectClickHouse)
		stmt, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok {
			t.Fatalf("expected SELECT, got %T", tree.Statements[0])
		}
		in, ok := stmt.Where.(*ast.InExpression)
		if !ok || !in.Bare || !in.Global || len(in.List) != 1 {
			t.Fatalf("unexpected IN node: %#v", stmt.Where)
		}
	})
	t.Run("is predicate", func(t *testing.T) {
		tree := parsePredicateCase(t, `SELECT 1 FROM t WHERE x IS NOT JSON OBJECT`, keywords.DialectOracle)
		stmt, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok {
			t.Fatalf("expected SELECT, got %T", tree.Statements[0])
		}
		p, ok := stmt.Where.(*ast.IsPredicateExpression)
		if !ok || !p.Not || p.Predicate != "JSON OBJECT" {
			t.Fatalf("unexpected IS node: %#v", stmt.Where)
		}
	})
	t.Run("member of", func(t *testing.T) {
		tree := parsePredicateCase(t, `SELECT 1 WHERE 'x' MEMBER OF ('[1]')`, keywords.DialectMySQL)
		stmt, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok {
			t.Fatalf("expected SELECT, got %T", tree.Statements[0])
		}
		b, ok := stmt.Where.(*ast.BinaryExpression)
		if !ok || b.Operator != "MEMBER OF" {
			t.Fatalf("unexpected MEMBER OF node: %#v", stmt.Where)
		}
	})
}

// TestPredicatesStayNames pins that the new words remain ordinary names
// where they are not operators: dialect gating and aliases keep working.
func TestPredicatesStayNames(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectMySQL, `SELECT * FROM t WHERE a BETWEEN symmetric + 1 AND 5`},
		{keywords.DialectSQLServer, `SELECT * FROM t WHERE a BETWEEN symmetric + 1 AND 5`},
		{keywords.DialectPostgreSQL, `SELECT a AS member FROM t`},
		{keywords.DialectMySQL, `SELECT a AS member FROM t`},
		{keywords.DialectPostgreSQL, `SELECT a AS overlaps FROM t`},
		{keywords.DialectPostgreSQL, `SELECT (a, b) AS overlaps FROM t`},
		{keywords.DialectPostgreSQL, `SELECT a AS operator FROM t`},
		{keywords.DialectPostgreSQL, `SELECT operator(1)`},
		{keywords.DialectOracle, `SELECT a AS nan FROM t`},
	} {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tc.sql, tc.dialect)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.sql, err)
			}
			ast.ReleaseAST(tree)
		})
	}
}

// TestPredicatesStayRejected pins the dialect gating of the new forms: where
// the engine has no such syntax the parser still reports an error.
func TestPredicatesStayRejected(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectMySQL, `SELECT 1 WHERE a BETWEEN SYMMETRIC 2 AND 1`},
		{keywords.DialectPostgreSQL, `SELECT 1 WHERE x = ANY (1, 2, 3)`},
		{keywords.DialectMySQL, `SELECT 1 WHERE x = ANY (1, 2, 3)`},
		{keywords.DialectPostgreSQL, `SELECT 1 WHERE x IN [1, 2]`},
		{keywords.DialectPostgreSQL, `SELECT 1 WHERE x IS NAN`},
		{keywords.DialectMySQL, `SELECT 1 WHERE x IS JSON`},
		{keywords.DialectPostgreSQL, `SELECT 1 WHERE 'x' MEMBER OF ('[1]')`},
		{keywords.DialectPostgreSQL, `UPDATE t SET a = 1 WHERE CURRENT OF`},
		{keywords.DialectPostgreSQL, `SELECT 1 + 2 OPERATOR(pg_catalog.) 3`},
		{keywords.DialectMySQL, `SELECT 1 + 2 OPERATOR(pg_catalog.+) 3`},
	} {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tc.sql, tc.dialect)
			if err == nil {
				ast.ReleaseAST(tree)
				t.Fatalf("expected an error for %q, got %s", tc.sql, tree.SQL())
			}
		})
	}
}
