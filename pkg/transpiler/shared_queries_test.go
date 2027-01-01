// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestSharedQueryRefusals(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, name string
	}{
		{dBigQuery, dOracle, "SELECT * FROM p PIVOT (SUM(a) FOR p.b IN (1))", "PIVOT FOR qualified"},
		{dOracle, dSnowflake, "SELECT * FROM t PIVOT (SUM(a) FOR (b,c) IN ((1,2)))", "PIVOT FOR (column list)"},
		{dClickHouse, dPostgres, "SELECT and(a,b) FROM t", "AND() function"},
		{dRedshift, dMySQL, "SELECT ARRAY(1, 2)", "ARRAY() function"},
		{dSnowflake, dPostgres, "SELECT ILIKE(a, 'x') FROM t", "ILIKE() function"},
		{dSQLite, dPostgres, "SELECT LIKE('x', a) FROM t", "LIKE() function"},
		{dBigQuery, dPostgres, "SELECT offset FROM t", "bare column name OFFSET"},
		{dSnowflake, dPostgres, "SELECT rename FROM t", "bare column name RENAME"},
		{dClickHouse, dPostgres, "SELECT all FROM t", "bare column name ALL"},
		{dOracle, dSQLServer, "SELECT top FROM t", "bare column name TOP"},
		{dSQLite, dPostgres, "SELECT some FROM t", "bare column name SOME"},
		{dPostgres, dMySQL, "SELECT a[1].b FROM t", "field after array subscript"},
		{dMySQL, dSQLite, "SELECT EXISTS((SELECT 1))", "EXISTS with parenthesized"},
		{dBigQuery, dSQLServer, "SELECT ARRAY((SELECT 1))", "ARRAY with parenthesized"},
		{dSnowflake, dPostgres, "SELECT $1.elem FROM @s", "positional column field"},
		{dPostgres, dMySQL, "SELECT * FROM (a JOIN b USING (id)) j", "alias after a parenthesized join"},
		{dPostgres, dBigQuery, "SELECT * FROM t JOIN (a JOIN b USING (id)) AS j ON j.id=t.id", "alias after a parenthesized join"},
		{dSQLServer, dPostgres, "SELECT {fn NOW()}", "ODBC"},
		{dSQLServer, dRedshift, "SELECT * FROM {oj a LEFT OUTER JOIN b ON a.id=b.id}", "outer join"},
	} {
		if out, err := Transpile(tc.sql, tc.from, tc.to); err == nil || !strings.Contains(err.Error(), tc.name) {
			t.Errorf("%s -> %s: %q %v", tc.sql, tc.to, out, err)
		}
	}
}

func TestSharedQueryAliasTranslation(t *testing.T) {
	for _, pair := range [][2]keywords.SQLDialect{{dPostgres, dSQLite}, {dSQLite, dPostgres}} {
		out, err := Transpile("SELECT j.id FROM (a JOIN b USING (id)) j", pair[0], pair[1])
		if err != nil || !strings.Contains(out, ") j") {
			t.Errorf("%v: %q %v", pair, out, err)
		}
	}
}

func TestSharedQueryScreen(t *testing.T) {
	for _, tc := range []struct {
		d    keywords.SQLDialect
		sql  string
		want bool
	}{
		{dPostgres, "SELECT count(*) AS n FROM a JOIN b USING (id)", false},
		{dClickHouse, "SELECT sum(a) FROM t WHERE a AND b IN (1,2) OR (x > 0)", false},
		{dPostgres, "SELECT * FROM /* comment */ (a JOIN b USING (id)) j", true},
		{dPostgres, "SELECT * FROM t JOIN (a JOIN b USING (id)) j ON true", true},
		{dPostgres, "SELECT * FROM t, (a JOIN b USING (id)) j", true},
		{dClickHouse, "SELECT And (a,b)", true},
		{dClickHouse, "SELECT Or(a,b)", true},
		{dClickHouse, "SELECT ARRAY(a,b)", true},
		{dBigQuery, "SELECT ARRAY( (SELECT 1))", true},
		{dMySQL, "SELECT EXISTS( /* x */ (SELECT 1))", true},
	} {
		tree, err := parser.ParseWithDialect(tc.sql, tc.d)
		if err != nil {
			t.Fatal(err)
		}
		if got := tree.HasSourceForms(); got != tc.want {
			t.Errorf("%s: marked=%v want %v", tc.sql, got, tc.want)
		}
		ast.ReleaseAST(tree)
	}
}
