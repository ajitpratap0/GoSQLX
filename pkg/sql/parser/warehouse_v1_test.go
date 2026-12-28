// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestWarehouseV1 is a local grammar baseline for #1044. The examples are
// project-written. See docs/SQL_COMPATIBILITY.md for the vendor references.
// V1 versions the fixtures, not the vendor engines.
func TestWarehouseV1(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
		name    string
		check   func(*testing.T, *ast.SelectStatement)
	}{
		{keywords.DialectSnowflake, "SELECT column1, column2 FROM (VALUES ('web', 20), ('store', 10)) ORDER BY column2 DESC",
			"values",
			func(t *testing.T, s *ast.SelectStatement) {
				t.Helper()
				if len(s.From) != 1 || len(s.OrderBy) != 1 || s.OrderBy[0].Ascending {
					t.Fatal("want one derived table and descending outer order")
				}
				v := s.From[0].DialectModifiers().Values
				if v == nil || v.Tail != nil || len(v.Rows) != 2 || len(v.Rows[0]) != 2 || len(v.Rows[1]) != 2 {
					t.Fatalf("want two pairs with no VALUES tail, got %+v", v)
				}
			}},
		{keywords.DialectBigQuery, "SELECT COUNT(order_id) FROM sales WHERE sold_at >= TIMESTAMP '2026-01-01 00:00:00+00'",
			"timestamp",
			func(t *testing.T, s *ast.SelectStatement) {
				t.Helper()
				pred, ok := s.Where.(*ast.BinaryExpression)
				if !ok || pred.Operator != ">=" {
					t.Fatalf("want timestamp lower bound, got %+v", s.Where)
				}
				lit, ok := pred.Right.(*ast.TypedLiteral)
				if !ok || lit.TypeName != "TIMESTAMP" || lit.Value != "2026-01-01 00:00:00+00" {
					t.Fatalf("want timestamp with UTC offset, got %+v", pred.Right)
				}
			}},
		{keywords.DialectRedshift, "SELECT region, COUNT(DISTINCT order_id) FROM sales GROUP BY GROUPING SETS((region), ())",
			"grouping_sets",
			func(t *testing.T, s *ast.SelectStatement) {
				t.Helper()
				if len(s.Columns) != 2 || len(s.GroupBy) != 1 {
					t.Fatal("want two projections and one grouping expression")
				}
				count, ok := s.Columns[1].(*ast.FunctionCall)
				if !ok || count.Name != "COUNT" || !count.Distinct || len(count.Arguments) != 1 {
					t.Fatalf("want COUNT(DISTINCT order_id), got %+v", s.Columns[1])
				}
				g, ok := s.GroupBy[0].(*ast.GroupingSetsExpression)
				if !ok || len(g.Sets) != 2 || len(g.Sets[0]) != 1 || len(g.Sets[1]) != 0 {
					t.Fatalf("want regional and grand totals, got %+v", s.GroupBy[0])
				}
			}},
		{keywords.DialectBigQuery, "SELECT COUNT(order_id) FROM sales GROUP BY () HAVING COUNT(*) > 0",
			"empty_group",
			func(t *testing.T, s *ast.SelectStatement) {
				t.Helper()
				if len(s.GroupBy) != 1 || s.Having == nil {
					t.Fatal("want an explicit grouping expression before HAVING")
				}
				group, ok := s.GroupBy[0].(*ast.TupleExpression)
				if !ok || len(group.Expressions) != 0 {
					t.Fatalf("want an empty grouping tuple, got %+v", s.GroupBy[0])
				}
			}},
		{keywords.DialectRedshift, "SELECT COUNT(ALL order_id), COUNT(order_id) FROM sales",
			"count_all",
			func(t *testing.T, s *ast.SelectStatement) {
				t.Helper()
				if len(s.Columns) != 2 {
					t.Fatal("want explicit and implicit ALL counts")
				}
				for i, col := range s.Columns {
					count, ok := col.(*ast.FunctionCall)
					if !ok || count.Name != "COUNT" || count.Distinct || count.DialectExtras().All != (i == 0) || len(count.Arguments) != 1 {
						t.Fatalf("unexpected COUNT at %d: %+v", i, col)
					}
					id, ok := count.Arguments[0].(*ast.Identifier)
					if !ok || id.Name != "order_id" {
						t.Fatalf("want order_id, got %+v", count.Arguments[0])
					}
				}
			}},
		{keywords.DialectRedshift, "SELECT COUNT(ALL amount * quantity) OVER (PARTITION BY region) FROM sales",
			"window_count_all",
			func(t *testing.T, s *ast.SelectStatement) {
				t.Helper()
				if len(s.Columns) != 1 {
					t.Fatal("want one window aggregate")
				}
				count, ok := s.Columns[0].(*ast.FunctionCall)
				if !ok || !count.DialectExtras().All || len(count.Arguments) != 1 || count.Over == nil || len(count.Over.PartitionBy) != 1 {
					t.Fatalf("want COUNT(ALL expression) with a partition, got %+v", s.Columns[0])
				}
				if arg, ok := count.Arguments[0].(*ast.BinaryExpression); !ok || arg.Operator != "*" {
					t.Fatalf("want multiplication, got %+v", count.Arguments[0])
				}
			}},
		{keywords.DialectRedshift, `SELECT COUNT(ALL "*"), COUNT(ALL (SELECT COUNT(*) FROM returns)) FROM sales`,
			"quoted_star_and_subquery",
			func(t *testing.T, s *ast.SelectStatement) {
				t.Helper()
				if len(s.Columns) != 2 {
					t.Fatal("want two counts")
				}
				quoted, ok := s.Columns[0].(*ast.FunctionCall)
				if !ok || len(quoted.Arguments) != 1 {
					t.Fatalf("want one quoted argument, got %+v", s.Columns[0])
				}
				if id, ok := quoted.Arguments[0].(*ast.Identifier); !ok || !id.Quoted || id.Name != "*" {
					t.Fatalf("want a column named *, got %+v", quoted.Arguments[0])
				}
				nested, ok := s.Columns[1].(*ast.FunctionCall)
				if !ok || len(nested.Arguments) != 1 {
					t.Fatalf("want one nested query, got %+v", s.Columns[1])
				}
				if _, ok := nested.Arguments[0].(*ast.SubqueryExpression); !ok {
					t.Fatalf("want a subquery, got %T", nested.Arguments[0])
				}
			}},
	} {
		t.Run(string(tc.dialect)+"/typed/"+tc.name, func(t *testing.T) {
			warehouseRoundTrip(t, tc.dialect, tc.sql, func(stmt ast.Statement) {
				s, ok := stmt.(*ast.SelectStatement)
				if !ok {
					t.Fatalf("want typed SELECT, got %T", stmt)
				}
				tc.check(t, s)
			})
		})
	}

	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectBigQuery, "SELECT COUNT(*) FROM sales GROUP BY region, ()"},
		{keywords.DialectBigQuery, "SELECT COUNT(*) FROM sales GROUP BY () WITH ROLLUP"},
		{keywords.DialectRedshift, "SELECT COUNT(ALL) FROM sales"},
		{keywords.DialectRedshift, "SELECT COUNT(ALL *) FROM sales"},
		{keywords.DialectRedshift, "SELECT COUNT(ALL sales.*) FROM sales"},
		{keywords.DialectRedshift, "SELECT COUNT(ALL (*)) FROM sales"},
		{keywords.DialectRedshift, "SELECT COUNT(ALL ((sales.*))) FROM sales"},
		{keywords.DialectRedshift, "SELECT COUNT(ALL * + 1) FROM sales"},
		{keywords.DialectRedshift, "SELECT COUNT(ALL 1 + sales.*) FROM sales"},
		{keywords.DialectRedshift, "SELECT COUNT(ALL (SELECT COUNT(*) FROM orders) + *) FROM sales"},
		{keywords.DialectRedshift, "SELECT COUNT(ALL item => order_id) FROM sales"},
		{keywords.DialectRedshift, "SELECT COUNT(ALL order_id, region) FROM sales"},
		{keywords.DialectRedshift, "SELECT COUNT(ALL order_id ORDER BY region) FROM sales"},
		{keywords.DialectRedshift, "SELECT f(ALL order_id) FROM sales"},
	} {
		t.Run(string(tc.dialect)+"/reject/"+tc.sql, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect)
			defer ast.ReleaseAST(tree)
			if !errors.Is(err, gosqlx.ErrSyntax) || gosqlx.ErrorLocation(err) == nil {
				t.Fatalf("want a located syntax error, got %v", err)
			}
		})
	}

	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
		reject  []keywords.SQLDialect
	}{
		{keywords.DialectSnowflake, "CREATE SEQUENCE order_ids START WITH 10 INCREMENT BY 5", nil},
		{keywords.DialectBigQuery, "ASSERT (SELECT COUNT(*) FROM sales) > 0 AS 'empty sales'",
			[]keywords.SQLDialect{keywords.DialectSnowflake, keywords.DialectRedshift}},
		{keywords.DialectRedshift, "UNLOAD ('SELECT order_id FROM sales') TO 's3://example-bucket/exports/' IAM_ROLE default",
			[]keywords.SQLDialect{keywords.DialectSnowflake, keywords.DialectBigQuery}},
	} {
		t.Run(string(tc.dialect)+"/opaque", func(t *testing.T) {
			warehouseRoundTrip(t, tc.dialect, tc.sql, func(stmt ast.Statement) {
				u, ok := stmt.(*ast.UtilityStatement)
				if !ok || u.Text != tc.sql {
					t.Fatalf("want utility text %q, got %T %+v", tc.sql, stmt, stmt)
				}
			})
		})
		// Dialect-specific utility keywords must not silently fall back
		// to an opaque statement in a dialect that does not recognize them.
		for _, d := range tc.reject {
			t.Run(string(d)+"/reject_"+string(tc.dialect)+"_utility", func(t *testing.T) {
				tree, err := gosqlx.ParseWithDialect(tc.sql, d)
				defer ast.ReleaseAST(tree)
				loc := gosqlx.ErrorLocation(err)
				if !errors.Is(err, gosqlx.ErrSyntax) || loc == nil || loc.Line != 1 || loc.Column != 1 {
					t.Fatalf("want syntax error at leading keyword in %q, got %v", tc.sql, err)
				}
			})
		}
	}
}

// Check the same semantic fields after parsing each renderer's actual output.
// The fixtures use canonical SQL so a stable but lossy first render also fails.
func warehouseRoundTrip(t *testing.T, d keywords.SQLDialect, sql string, check func(ast.Statement)) {
	t.Helper()
	opts := ast.ReadableStyle()
	opts.Dialect = string(d)
	renderBoth := func(input string) (string, string) {
		t.Helper()
		tree, err := gosqlx.ParseWithDialect(input, d)
		if err != nil {
			t.Fatalf("parse %q: %v", input, err)
		}
		defer ast.ReleaseAST(tree)
		if len(tree.Statements) != 1 {
			t.Fatalf("parse %q: got %d statements, want one", input, len(tree.Statements))
		}
		check(tree.Statements[0])
		canonical := tree.SQL()
		if canonical != sql {
			t.Fatalf("render %q: got %q, want %q", input, canonical, sql)
		}
		formatted, err := formatter.FormatASTChecked(tree, opts)
		if err != nil {
			t.Fatalf("format %q: %v", input, err)
		}
		return canonical, formatted
	}
	canonical, formatted := renderBoth(sql)
	for _, output := range []string{canonical, formatted} {
		if _, again := renderBoth(output); again != formatted {
			t.Fatalf("format changed on reparse: %q -> %q", formatted, again)
		}
	}
}
