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
