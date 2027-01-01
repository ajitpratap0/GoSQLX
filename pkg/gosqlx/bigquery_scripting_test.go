// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestGoogleSQLScriptMetadata(t *testing.T) {
	for _, tc := range []struct {
		sql                        string
		tables, columns, functions []string
	}{
		{"CREATE FUNCTION d.f(x INT64) RETURNS INT64 OPTIONS(description='desc') AS ((SELECT SUM(amount) FROM orders WHERE id=x))", []string{"orders"}, []string{"amount", "id"}, []string{"SUM"}},
		{"CREATE PROCEDURE d.p(x INT64) OPTIONS(strict_mode=false) BEGIN DECLARE n DEFAULT (SELECT MAX(cost) FROM sales); SET n = n + x; FOR r IN (SELECT a FROM src) DO INSERT INTO dest SELECT r.a, x, n; END FOR; EXCEPTION WHEN ERROR THEN SELECT reason FROM errors; END", []string{"dest", "errors", "sales", "src"}, []string{"a", "cost", "reason"}, []string{"MAX"}},
		{"BEGIN DECLARE v INT64; SELECT v; EXCEPTION WHEN ERROR THEN SELECT v FROM log_rows; END", []string{"log_rows"}, []string{"v"}, nil},
		{"DECLARE a, b DEFAULT (SELECT MAX(amount) FROM sales); SELECT a + b", []string{"sales"}, []string{"amount"}, []string{"MAX"}},
		{"BEGIN IF EXISTS (SELECT 1 FROM input_rows) THEN WHILE x > 1 DO SET x = (SELECT MIN(a) FROM t); END WHILE; ELSE SELECT SUM(qty) FROM archive; END IF; END", []string{"archive", "input_rows", "t"}, []string{"a", "qty", "x"}, []string{"MIN", "SUM"}},
	} {
		tree, err := gosqlx.ParseWithDialect(tc.sql, keywords.DialectBigQuery)
		if err != nil {
			t.Errorf("%s: %v", tc.sql, err)
			continue
		}
		got := gosqlx.ExtractMetadata(tree)
		if !slices.Equal(got.Tables, tc.tables) || !slices.Equal(got.Columns, tc.columns) || !slices.Equal(got.Functions, tc.functions) {
			t.Errorf("%s: %+v", tc.sql, got)
		}
		ast.ReleaseAST(tree)
	}
}
