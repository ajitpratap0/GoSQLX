// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestExtractMetadataSQLServerBlocks(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		sql                        string
		tables, columns, functions []string
	}{
		{
			name:   "begin end example",
			sql:    `BEGIN SELECT a FROM t1 JOIN t2 ON t1.id = t2.id; UPDATE t3 SET x = 1; END`,
			tables: []string{"t1", "t2", "t3"}, columns: []string{"a", "id", "x"}, functions: []string{},
		},
		{
			name:   "begin end function",
			sql:    `BEGIN SELECT UPPER(a) FROM t1; END`,
			tables: []string{"t1"}, columns: []string{"a"}, functions: []string{"UPPER"},
		},
		{
			name:   "try and catch",
			sql:    `BEGIN TRY SELECT UPPER(a) FROM t1; END TRY BEGIN CATCH SELECT ERROR_MESSAGE(), b FROM t2; UPDATE t3 SET x = 1; END CATCH`,
			tables: []string{"t1", "t2", "t3"}, columns: []string{"a", "b", "x"}, functions: []string{"ERROR_MESSAGE", "UPPER"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			metadata := gosqlx.ExtractMetadata(tree)
			for _, check := range []struct {
				name      string
				got, want []string
			}{
				{"Metadata.Tables", metadata.Tables, tc.tables},
				{"Metadata.Columns", metadata.Columns, tc.columns},
				{"Metadata.Functions", metadata.Functions, tc.functions},
				{"ExtractTables", gosqlx.ExtractTables(tree), tc.tables},
				{"ExtractColumns", gosqlx.ExtractColumns(tree), tc.columns},
				{"ExtractFunctions", gosqlx.ExtractFunctions(tree), tc.functions},
			} {
				if !reflect.DeepEqual(check.got, check.want) {
					t.Errorf("%s = %v, want %v", check.name, check.got, check.want)
				}
			}
		})
	}
}
