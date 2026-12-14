// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"reflect"
	"sort"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Metadata sees the tables of the typed forms of formerly verbatim
// statements (#1047): the target and source of COPY INTO (not a stage
// location), the table of a trigger or materialized view log, and the
// tables of a trigger or task body. Before #1047 these statements reported
// no tables.
func TestExtractTables_TypedFormerlyVerbatimStatements(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
		want    []string
	}{
		{keywords.DialectSnowflake, "COPY INTO raw FROM @stage/p/ FILE_FORMAT = (TYPE = CSV)", []string{"raw"}},
		{keywords.DialectSnowflake, "COPY INTO @out/ FROM orders", []string{"orders"}},
		{keywords.DialectSnowflake, "COPY INTO @out/ FROM (SELECT a FROM orders)", []string{"orders"}},
		{keywords.DialectSnowflake, "CREATE TASK tk AS INSERT INTO summary SELECT a FROM sales", []string{"sales", "summary"}},
		{keywords.DialectPostgreSQL, "CREATE TRIGGER trg BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION touch()", []string{"users"}},
		{keywords.DialectSQLite, "CREATE TRIGGER trg AFTER INSERT ON tx BEGIN UPDATE accounts SET n = n + 1; END", []string{"accounts", "tx"}},
		{keywords.DialectOracle, "CREATE MATERIALIZED VIEW LOG ON orders WITH ROWID", []string{"orders"}},
		{keywords.DialectOracle, "DROP MATERIALIZED VIEW LOG ON orders", []string{"orders"}},
		{keywords.DialectOracle, "ALTER PACKAGE p COMPILE", nil},
	}
	for _, tc := range tests {
		t.Run(tc.sql, func(t *testing.T) {
			tree, err := ParseWithDialect(tc.sql, tc.dialect)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			got := ExtractTables(tree)
			sort.Strings(got)
			if len(got) == 0 && len(tc.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ExtractTables = %v, want %v", got, tc.want)
			}
		})
	}
}
