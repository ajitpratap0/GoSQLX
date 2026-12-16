// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// TestBigQuerySpellings_WrittenAsInSource pins the BigQuery spellings SQL()
// writes back as the source wrote them, so formatting keeps the statement's
// tokens (and its fingerprint): a dashed project or table name stays bare,
// and a raw bytes literal keeps the order of its br / rb introducer.
func TestBigQuerySpellings_WrittenAsInSource(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM my-project.d.t",
		"SELECT * FROM my-dashed-project.d.t x",
		"SELECT * FROM my-table",
		"SELECT * FROM my-project-2.d.t",
		"DROP TABLE my-project.d.t",
		"TRUNCATE TABLE my-project.d.t",
		"SELECT br'a\\d', rb'a\\d', br'x', r'y' FROM t",
	} {
		t.Run(sql, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(sql, keywords.DialectBigQuery)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			if got := tree.SQL(); got != sql {
				t.Errorf("SQL() = %q, want %q", got, sql)
			}
		})
	}
}

// TestBigQueryDashedName_RestyledDelimited checks that a dashed name whose
// bare mark is dropped, as when a tree is rendered for another dialect, is
// written delimited, the form every dialect reads as one name.
func TestBigQueryDashedName_RestyledDelimited(t *testing.T) {
	tree, err := parser.ParseWithDialect("SELECT * FROM my-project.d.t", keywords.DialectBigQuery)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	defer ast.ReleaseAST(tree)
	ast.SetNameQuoteStyle(tree.Statements[0], '"', false)
	if got, want := tree.SQL(), `SELECT * FROM "my-project".d.t`; got != want {
		t.Errorf("SQL() = %q, want %q", got, want)
	}
}
