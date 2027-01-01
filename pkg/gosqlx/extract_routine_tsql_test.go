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

func TestExtractRoutineTableVariables(t *testing.T) {
	for _, tc := range []struct {
		name string
		sql  string
		want []string
	}{
		{"procedure", "CREATE PROC p AS BEGIN DECLARE @t TABLE(id int); INSERT INTO @t SELECT id FROM orders; SELECT id FROM @t; END;", []string{"orders"}},
		{"function", "CREATE FUNCTION f() RETURNS @t TABLE(id int) AS BEGIN INSERT INTO @t SELECT id FROM orders; RETURN; END;", []string{"orders"}},
		{"bracketed", "CREATE PROC p AS BEGIN DECLARE @t TABLE(id int); INSERT INTO @t SELECT id FROM [@t]; END;", []string{"@t"}},
		{"outside", "SELECT id FROM @t", []string{"@t"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			if got := gosqlx.ExtractTables(tree); !slices.Equal(got, tc.want) {
				t.Errorf("tables = %q, want %q", got, tc.want)
			}
			var wantQualified []gosqlx.QualifiedName
			for _, name := range tc.want {
				wantQualified = append(wantQualified, gosqlx.QualifiedName{Name: name})
			}
			if got := gosqlx.ExtractTablesQualified(tree); !slices.Equal(got, wantQualified) {
				t.Errorf("qualified tables = %v, want %v", got, wantQualified)
			}
		})
	}
}

func TestExtractTSQLSystemVariables(t *testing.T) {
	const query = "SELECT @@rowcount, @@FETCH_STATUS, @@VERSION, @@SPID, @@IDENTITY, @@TRANCOUNT, [@@VERSION], t.[@@SPID], id FROM t"
	for _, tc := range []struct{ name, sql string }{
		{"outside", query},
		{"procedure", "CREATE PROC p AS BEGIN " + query + "; END;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			want := []string{"@@SPID", "@@VERSION", "id"}
			if got := gosqlx.ExtractColumns(tree); !slices.Equal(got, want) {
				t.Errorf("columns = %q, want %q", got, want)
			}
			wantQualified := []gosqlx.QualifiedName{{Name: "@@VERSION"}, {Name: "id"}, {Table: "t", Name: "@@SPID"}}
			if got := gosqlx.ExtractColumnsQualified(tree); !slices.Equal(got, wantQualified) {
				t.Errorf("qualified columns = %v, want %v", got, wantQualified)
			}
		})
	}
}
