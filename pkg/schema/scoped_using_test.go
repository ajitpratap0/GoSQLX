// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func TestScopedCatalogUsing(t *testing.T) {
	cat := scopeCatalog()
	for _, tc := range []struct{ schema, table, extra string }{{"public", "users", "left_only"}, {"sales", "orders", "right_only"}} {
		s, ok := cat.GetSchema(tc.schema)
		if !ok {
			t.Fatal(tc.schema)
		}
		table, ok := s.GetTable(tc.table)
		if !ok {
			t.Fatal(tc.table)
		}
		for _, key := range []string{"value_col", tc.extra} {
			table.AddColumn(&schema.Column{Name: key, DataType: "INT"})
		}
	}
	v := schema.NewScopedCatalogValidator(cat)
	for _, tc := range []struct{ name, sql, severity, contains string }{
		{"J5", "SELECT id FROM users u JOIN sales.orders o USING (id)", "", ""},
		{"cte", "WITH ids AS (SELECT id FROM users) SELECT id FROM ids JOIN sales.orders USING (id)", "", ""},
		{"cte missing left", "WITH ids AS (SELECT id AS other FROM users) SELECT 1 FROM ids JOIN sales.orders USING (id)", "error", "id"},
		{"cte missing right", "WITH ids AS (SELECT id AS other FROM users) SELECT 1 FROM users JOIN ids USING (id)", "error", "id"},
		{"no outer fallback", "WITH ids AS (SELECT id AS other FROM users) SELECT id FROM users WHERE EXISTS (SELECT 1 FROM ids JOIN orders USING (id))", "error", "id"},
		{"CTE merged chain", "WITH a AS (SELECT id FROM users), b AS (SELECT id FROM a JOIN orders USING (id)) SELECT id FROM b JOIN users USING (id)", "", ""},
		{"CTE unknown width", "WITH a AS (SELECT * FROM users) SELECT id FROM a JOIN orders USING (id)", "warning", "incomplete"},
		{"CTE merged invalid", "WITH a AS (SELECT bad FROM users JOIN orders USING (id)) SELECT bad FROM a", "error", "bad"},
		{"later comma", "SELECT 1 FROM users u JOIN orders o USING (id), users x JOIN orders y ON u.id=y.id", "warning", "incomplete"},
		{"later grouped join", "SELECT u.id FROM users u JOIN orders o USING (id) JOIN (users x JOIN orders y ON x.id=y.id) ON x.id=u.id", "warning", "incomplete"},
		{"grouped input", "SELECT u.id FROM users u JOIN (users x JOIN orders y USING (id)) USING (id)", "warning", "incomplete"},
		{"qualified", "SELECT u.id, o.id FROM users u JOIN sales.orders o USING (id)", "", ""},
		{"chained", "SELECT id FROM users u JOIN sales.orders o USING (id) JOIN users v USING (id)", "", ""},
		{"later conflict", "SELECT id FROM users u JOIN sales.orders o USING (id) JOIN users v ON v.id=o.id", "warning", "ambiguous"},
		{"left conflict", "SELECT 1 FROM users u JOIN users v ON u.id=v.id JOIN orders o USING (id)", "error", "ambiguous"},
		{"unknown id", "SELECT 1 FROM users u JOIN orders o USING (missing)", "error", "missing"},
		{"duplicate key", "SELECT id FROM users u JOIN orders o USING (id, id)", "error", "id"},
		{"grouped", "SELECT id, COUNT(*) FROM users u JOIN sales.orders o USING (id) GROUP BY id", "", ""},
		{"ungrouped", "SELECT id, COUNT(*) FROM users u JOIN sales.orders o USING (id)", "error", "non-aggregated"},
		{"outer merged identity", "SELECT id, COUNT(*) FROM users u FULL JOIN sales.orders o USING (id) GROUP BY u.id", "error", "GROUP BY"},
		{"outer", "SELECT 1 FROM users u JOIN sales.orders o USING (id) WHERE EXISTS (SELECT id)", "", ""},
		{"aliased", "SELECT users.id FROM users u JOIN orders o USING (id)", "error", "users"},
		{"predicate", "SELECT id FROM users u JOIN orders o USING (id) WHERE o.bad=1", "error", "bad"},
		{"unsupported", "SELECT id FROM users u NATURAL JOIN orders o", "warning", "incomplete"},
		{"quoted key", "SELECT id FROM users u JOIN orders o USING (\"id\")", "", ""},
		{"non-key conflict", "SELECT value_col FROM users u JOIN orders o USING (id)", "warning", "ambiguous"},
		{"multiple keys", "SELECT value_col, id FROM users u JOIN orders o USING (id, value_col)", "", ""},
		{"left absent", "SELECT 1 FROM users u JOIN orders o USING (right_only)", "error", "right_only"},
		{"right absent", "SELECT 1 FROM users u JOIN orders o USING (left_only)", "error", "left_only"},
		{"no outer fallback", "SELECT 1 FROM orders WHERE EXISTS (SELECT 1 FROM users u JOIN orders o USING (right_only))", "error", "right_only"},
		{"unmerged group", "SELECT u.id, COUNT(*) FROM users u FULL JOIN sales.orders o USING (id) GROUP BY id", "error", "GROUP BY"},
		{"self qualified", "SELECT a.id, b.id, id FROM users a JOIN users b USING (id)", "", ""},
		{"predicate on later join", "SELECT x.id FROM users u JOIN orders o USING (id) JOIN users x ON id=x.id", "warning", "ambiguous"},
		{"outer grouping", "SELECT id FROM users JOIN orders USING (id) WHERE EXISTS (SELECT id, COUNT(*))", "", ""},
		{"inner grouped", "SELECT u.id, COUNT(*) FROM users u JOIN orders o USING (id) GROUP BY id", "", ""},
		{"right grouped", "SELECT id, COUNT(*) FROM users u RIGHT JOIN orders o USING (id) GROUP BY o.id", "", ""},
		{"left grouped", "SELECT id, COUNT(*) FROM users u LEFT JOIN orders o USING (id) GROUP BY u.id", "", ""},
		{"mixed grouped", "SELECT id, COUNT(*) FROM users u LEFT JOIN orders o USING (id) GROUP BY o.id", "error", "GROUP BY"},
		{"full chain", "SELECT id, COUNT(*) FROM users u FULL JOIN orders o USING (id) JOIN users v USING (id) GROUP BY id", "", ""},
		{"full correlation", "SELECT id FROM users u FULL JOIN orders o USING (id) WHERE EXISTS (SELECT id, COUNT(*))", "", ""},
		{"multiple names", "SELECT left_only, right_only FROM users u JOIN orders o USING (id)", "", ""},
		{"unknown qualifier", "SELECT bogus.id FROM users u JOIN orders o USING (id)", "error", "bogus"},
		{"unknown table", "SELECT id FROM users u JOIN absent o USING (id)", "error", "absent"},
		{"nested select", "SELECT id FROM users u JOIN orders o USING (id) WHERE EXISTS (SELECT bad FROM users)", "error", "bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ds, err := v.Validate(tc.sql)
			if err != nil {
				t.Fatal(err)
			}
			tree, err := gosqlx.Parse(tc.sql)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			before := tree.SQL()
			if !slices.Equal(ds, v.ValidateAST(tree)) || !slices.Equal(ds, schema.ValidateQueryScoped(tree, cat)) || before != tree.SQL() {
				t.Fatal("inconsistent diagnostics or caller's tree changed")
			}
			if tc.severity == "" {
				if len(ds) != 0 {
					t.Fatalf("unexpected diagnostics: %v", ds)
				}
				return
			}
			if len(ds) != 1 || ds[0].Severity != tc.severity || !strings.Contains(ds[0].Message, tc.contains) {
				t.Fatalf("want one %s containing %q, got %v", tc.severity, tc.contains, ds)
			}
		})
	}
}
