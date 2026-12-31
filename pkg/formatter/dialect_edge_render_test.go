// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestFormatDialectHintsAndSubcolumns(t *testing.T) {
	for _, tc := range []struct {
		name      string
		dialect   keywords.SQLDialect
		input     string
		want      string
		caseStyle ast.KeywordCase
	}{
		{"insert hint separator", keywords.DialectSQLServer,
			"insert into archive with (tablock, holdlock) (id) select id from incoming",
			"INSERT INTO archive WITH (TABLOCK, HOLDLOCK) (id) SELECT id FROM incoming", ast.KeywordUpper},
		{"ClickHouse subcolumn operators", keywords.DialectClickHouse,
			"select payload.price.:Decimal64(2), payload.^product from events",
			"select payload.price.:Decimal64(2), payload.^product from events", ast.KeywordLower},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tc.input, tc.dialect)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			opts := ast.FormatOptions{
				Dialect:       string(tc.dialect),
				SourceDialect: string(tc.dialect),
				KeywordCase:   tc.caseStyle,
			}
			got, err := formatter.FormatASTChecked(tree, opts)
			if err != nil || got != tc.want {
				t.Fatalf("format %q = %q, %v, want %q", tc.input, got, err, tc.want)
			}
		})
	}
}
