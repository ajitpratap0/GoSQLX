// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func rejectFaithful(t *testing.T, sql string, dialects ...keywords.SQLDialect) {
	t.Helper()
	for _, d := range dialects {
		if tree, err := parseIn(d, sql); err == nil {
			t.Errorf("%s accepted %s as %s", d, sql, tree.SQL())
			ast.ReleaseAST(tree)
		}
	}
}

func TestFaithfulOperators(t *testing.T) {
	for _, op := range []string{"~~", "~~*", "!~~", "!~~*", "?-", "?-|", "?||", "?#"} {
		sql := "SELECT a " + op + " b FROM t"
		tree := parseWith(t, sql, keywords.DialectPostgreSQL)
		b, ok := tree.Statements[0].(*ast.SelectStatement).Columns[0].(*ast.BinaryExpression)
		if !ok || b.Operator != op || !strings.Contains(tree.SQL(), op) {
			t.Errorf("%s: %#v -> %s", sql, b, tree.SQL())
		}
		if op == "~~" || op == "?-" {
			rejectFaithful(t, sql, "mysql", "sqlserver", "clickhouse", "sqlite", "generic")
		}
	}
	tree := parseWith(t, "SELECT a ~ ~b, a ? -b FROM t", "postgresql")
	if strings.Contains(tree.SQL(), "~~") || strings.Contains(tree.SQL(), "?-") {
		t.Error(tree.SQL())
	}
}

func TestFaithfulNames(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{"postgresql", `SELECT "normalize"(a), "left"(a, 1), "greatest"(a, b) FROM t`},
		{"clickhouse", "SELECT \"аб\", `字段` FROM t"},
		{"clickhouse", "SHOW COLUMNS FROM `tab.with.dots`"},
		{"mysql", "SHOW INDEX FROM db.`tab.with.dots`"},
		{"clickhouse", "ALTER TABLE t UPDATE `info.id` = 1 WHERE 1"},
		{"clickhouse", "SELECT * FROM t AS global CROSS JOIN u AS paste"},
		{"sqlserver", "SELECT * FROM t AS start WITH (NOLOCK)"},
		{"sqlserver", "SELECT * FROM srv...t"},
	} {
		tree := parseWith(t, tc.sql, tc.dialect)
		for _, s := range formatterOutputs(tree) {
			if !strings.EqualFold(strings.TrimSuffix(strings.Join(strings.Fields(s), " "), ";"), tc.sql) {
				t.Errorf("%s -> %s", tc.sql, s)
			}
		}
	}
	tree := parseWith(t, "ALTER TABLE t UPDATE `info.id` = 1, info.id = 2 WHERE 1", "clickhouse")
	a := tree.Statements[0].(*ast.AlterStatement).Operation.(*ast.AlterTableOperation).Assignments
	one, two := a[0].Column.(*ast.Identifier), a[1].Column.(*ast.Identifier)
	if one.Name != "info.id" || !one.Quotes.Part(0) || two.Table != "info" || two.Name != "id" {
		t.Fatalf("%#v, %#v", one, two)
	}
	rejectFaithful(t, "SELECT * FROM srv...t", "postgresql", "mysql", "clickhouse")
	rejectFaithful(t, "ALTER TABLE t UPDATE `info.id` = 1 WHERE 1", "mysql", "sqlserver")
}
