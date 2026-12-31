// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestWarehouseDuckDBViewOptions(t *testing.T) {
	const sql = "CREATE OR REPLACE VIEW v (c) WITH ('format-version' = 2, enabled = true) AS SELECT 1"
	s := warehouseTree[*ast.CreateViewStatement](t, keywords.DialectDuckDB, sql)
	o := s.Options[0]
	if o.Name != "WITH" || o.Form != ast.TableOptionList || len(o.Sub) != 2 ||
		!o.Sub[0].StringName || o.Sub[0].Name != "format-version" || o.Sub[0].Value != "2" || !o.Sub[1].HasValue {
		t.Fatalf("unexpected view options: %#v", o)
	}
	rejectWarehouseForm(t, sql, keywords.DialectSQLite, keywords.DialectBigQuery, keywords.DialectMySQL)
}

func TestWarehouseDuckDBAggregateOrderAll(t *testing.T) {
	const sql = "SELECT ARRAY_AGG(DISTINCT x ORDER BY ALL DESC NULLS FIRST) FROM t"
	s := warehouseTree[*ast.SelectStatement](t, keywords.DialectDuckDB, sql)
	f := s.Columns[0].(*ast.FunctionCall)
	o := f.OrderBy[0]
	if _, ok := o.Expression.(*ast.OrderByAll); !ok || o.Ascending || o.NullsFirst == nil || !*o.NullsFirst || !f.Distinct {
		t.Fatalf("unexpected aggregate ordering: %#v", o)
	}
	rejectWarehouseForm(t, sql, keywords.DialectPostgreSQL, keywords.DialectBigQuery, keywords.DialectSQLite, keywords.DialectClickHouse)
	rejectWarehouseForm(t, "SELECT ARRAY_AGG(x ORDER BY ALL, y) FROM t", keywords.DialectDuckDB)
}

func rejectWarehouseForm(t *testing.T, sql string, dialects ...keywords.SQLDialect) {
	t.Helper()
	for _, other := range dialects {
		if tree, err := parser.ParseWithDialect(sql, other); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s accepted %s", other, sql)
		}
	}
}
