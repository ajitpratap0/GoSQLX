// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoveragePostgreSQLDDLQueryTree(t *testing.T) {
	tree := parseCoveragePostgres(t, `CREATE TEMP TABLE t (c) ON COMMIT DROP AS EXECUTE q(1) WITH NO DATA;
CREATE MATERIALIZED VIEW v USING "Heap" AS SELECT 1 WITH NO DATA;
EXPLAIN (COSTS OFF) CREATE MATERIALIZED VIEW v AS SELECT 1 AS a WITH NO DATA;
EXPLAIN (ANALYZE, BUFFERS) EXECUTE q(2)`)
	s := tree.Statements[0].(*ast.CreateTableStatement)
	e := s.AsQuery.(*ast.PreparedExecuteStatement)
	if !s.Temporary || s.AsColumns[0] != "c" || s.Options[0].Name != "ON COMMIT DROP" ||
		e.Name.Name != "q" || len(e.Args) != 1 || s.WithData == nil || *s.WithData {
		t.Fatalf("CTAS execute = %#v, %#v", s, e)
	}
	view := tree.Statements[1].(*ast.CreateMaterializedViewStatement)
	if view.AccessMethod == nil || view.AccessMethod.Name != "Heap" || view.AccessMethod.Quote == 0 {
		t.Fatalf("view access method = %#v", view.AccessMethod)
	}
	explain := tree.Statements[2].(*ast.ExplainStatement)
	opts := explain.StructuredOptions
	if !opts.Parenthesized || len(opts.Items) != 1 || opts.Items[0].Name != "COSTS" || opts.Items[0].Value != "OFF" {
		t.Fatalf("explain view options = %#v", opts)
	}
	if _, ok := explain.Statement.(*ast.CreateMaterializedViewStatement); !ok {
		t.Fatalf("explain target = %T", explain.Statement)
	}
	explain = tree.Statements[3].(*ast.ExplainStatement)
	if len(explain.StructuredOptions.Items) != 2 || len(explain.Children()) != 3 || len(explain.Statement.(*ast.PreparedExecuteStatement).Args) != 1 {
		t.Fatalf("explain execute = %#v", explain)
	}
}

func TestCoveragePostgreSQLDDLQueryDialects(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectGeneric, keywords.DialectMySQL, keywords.DialectSQLServer} {
		for _, sql := range []string{
			"CREATE TABLE t AS EXECUTE q(1)",
			"CREATE MATERIALIZED VIEW v USING heap AS SELECT 1",
			"EXPLAIN (COSTS OFF) CREATE MATERIALIZED VIEW v AS SELECT 1",
			"EXPLAIN (ANALYZE, BUFFERS) EXECUTE q(2)",
		} {
			if err := ValidateWithDialect(sql, d); err == nil {
				t.Errorf("%s accepted %s", d, sql)
			}
		}
	}
}
