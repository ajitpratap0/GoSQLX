package formatter_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestSelectTailClausesRoundTrip pins SELECT tail clauses, CTE forms and
// FROM items that real engines accept: each must parse, render, and render
// to the same SQL again after a reparse (tree.SQL() and the formatter).
func TestSelectTailClausesRoundTrip(t *testing.T) {
	cases := []struct {
		dialect keywords.SQLDialect
		sql     string
		want    string // expected tree.SQL() (compared case-insensitively on whitespace-normalised text)
	}{
		// ClickHouse
		{keywords.DialectClickHouse, `WITH toDate('2024-01-01') AS start SELECT start`, `WITH toDate('2024-01-01') AS start SELECT start`},
		{keywords.DialectClickHouse, `WITH 1 + 2 AS n SELECT n`, `WITH 1 + 2 AS n SELECT n`},
		{keywords.DialectClickHouse, `SELECT 1 INTO OUTFILE 'x.csv'`, `SELECT 1 INTO OUTFILE 'x.csv'`},
		{keywords.DialectClickHouse, `SELECT a FROM t INTO OUTFILE 'x.csv' AND STDOUT COMPRESSION 'gzip' LEVEL 3 FORMAT CSV`, `SELECT a FROM t INTO OUTFILE 'x.csv' AND STDOUT COMPRESSION 'gzip' LEVEL 3 FORMAT CSV`},
		{keywords.DialectClickHouse, `SELECT a FROM t ORDER BY a ASC NULLS LAST COLLATE 'en'`, `SELECT a FROM t ORDER BY a NULLS LAST COLLATE 'en'`},
		{keywords.DialectClickHouse, `SELECT * FROM a JOIN b USING id`, `SELECT * FROM a INNER JOIN b USING (id)`},
		{keywords.DialectClickHouse, `SELECT * FROM a JOIN b USING id, name`, `SELECT * FROM a INNER JOIN b USING (id, name)`},
		{keywords.DialectClickHouse, `SELECT * FROM {t:Identifier}`, `SELECT * FROM {t:Identifier}`},
		// PostgreSQL
		{keywords.DialectPostgreSQL, `SELECT * FROM parent_tbl *`, `SELECT * FROM parent_tbl *`},
		{keywords.DialectPostgreSQL, `SELECT * FROM parent_tbl * AS p WHERE p.id = 1`, `SELECT * FROM parent_tbl * p WHERE p.id = 1`},
		{keywords.DialectPostgreSQL, `SELECT * FROM JSON_TABLE('{"a":1}', '$' COLUMNS (a int PATH '$.a')) AS jt`, `SELECT * FROM JSON_TABLE('{"a":1}', '$' COLUMNS (a int PATH '$.a')) jt`},
		{keywords.DialectPostgreSQL, `SELECT a FROM t GROUP BY DISTINCT a, b`, `SELECT a FROM t GROUP BY DISTINCT a, b`},
		// MySQL
		{keywords.DialectMySQL, `SELECT * FROM t1, t2 FOR SHARE OF t1 FOR UPDATE OF t2`, `SELECT * FROM t1, t2 FOR SHARE OF t1 FOR UPDATE OF t2`},
		{keywords.DialectPostgreSQL, `SELECT * FROM t1, t2 FOR UPDATE OF t1 NOWAIT FOR SHARE OF t2 SKIP LOCKED`, `SELECT * FROM t1, t2 FOR UPDATE OF t1 NOWAIT FOR SHARE OF t2 SKIP LOCKED`},
		// MariaDB
		{keywords.DialectMariaDB, `SELECT * FROM t FOR SYSTEM_TIME AS OF NOW() - INTERVAL 1 DAY`, `SELECT * FROM t FOR SYSTEM_TIME AS OF NOW() - INTERVAL 1 DAY`},
		{keywords.DialectMariaDB, `SELECT * FROM t FOR SYSTEM_TIME AS OF CURRENT_TIMESTAMP - INTERVAL 1 DAY`, `SELECT * FROM t FOR SYSTEM_TIME AS OF CURRENT_TIMESTAMP - INTERVAL 1 DAY`},
		{keywords.DialectMariaDB, `SELECT * FROM t FOR SYSTEM_TIME AS OF TRANSACTION 5`, `SELECT * FROM t FOR SYSTEM_TIME AS OF TRANSACTION 5`},
		{keywords.DialectMariaDB, `SELECT * FROM t FOR SYSTEM_TIME BETWEEN TRANSACTION 1 AND 5`, `SELECT * FROM t FOR SYSTEM_TIME BETWEEN TRANSACTION 1 AND 5`},
		{keywords.DialectMariaDB, `SELECT * FROM t FOR SYSTEM_TIME FROM TRANSACTION 1 TO 5`, `SELECT * FROM t FOR SYSTEM_TIME FROM TRANSACTION 1 TO 5`},
		{keywords.DialectMariaDB, `SELECT * FROM (t1, t2)`, `SELECT * FROM (t1, t2)`},
		{keywords.DialectMariaDB, `SELECT * FROM (t1, t2) JOIN t3 ON t1.a = t3.a`, `SELECT * FROM (t1, t2) INNER JOIN t3 ON t1.a = t3.a`},
		{keywords.DialectMariaDB, `WITH RECURSIVE c AS (SELECT 1 AS x UNION ALL SELECT x + 1 FROM c WHERE x < 3) CYCLE x RESTRICT SELECT * FROM c`, `WITH RECURSIVE c AS (SELECT 1 AS x UNION ALL SELECT x + 1 FROM c WHERE x < 3) CYCLE x RESTRICT SELECT * FROM c`},
		{keywords.DialectMariaDB, `SELECT * FROM t PROCEDURE ANALYSE()`, `SELECT * FROM t PROCEDURE ANALYSE()`},
		{keywords.DialectMariaDB, `SELECT * FROM t PROCEDURE ANALYSE(10, 2000)`, `SELECT * FROM t PROCEDURE ANALYSE(10, 2000)`},
		// Generic / ANSI
		{keywords.DialectGeneric, `VALUES (1), (2) ORDER BY 1 DESC`, `VALUES (1), (2) ORDER BY 1 DESC`},
		{keywords.DialectGeneric, `VALUES (1), (2) ORDER BY 1 LIMIT 1 OFFSET 1`, `VALUES (1), (2) ORDER BY 1 LIMIT 1 OFFSET 1`},
		{keywords.DialectPostgreSQL, `VALUES (1), (2) ORDER BY 1 FETCH FIRST 1 ROWS ONLY`, `VALUES (1), (2) ORDER BY 1 FETCH FIRST 1 ROW ONLY`},
		{keywords.DialectGeneric, `SELECT a FROM t GROUP BY ()`, `SELECT a FROM t GROUP BY ()`},
		// Oracle
		{keywords.DialectOracle, `SELECT * FROM t FOR UPDATE OF t.c`, `SELECT * FROM t FOR UPDATE OF t.c`},
		{keywords.DialectOracle, `SELECT * FROM t1 PARTITION BY (c) RIGHT OUTER JOIN t2 ON t1.a = t2.a`, `SELECT * FROM t1 PARTITION BY (c) RIGHT JOIN t2 ON t1.a = t2.a`},
		// Snowflake
		{keywords.DialectSnowflake, `SELECT * FROM t ORDER BY ALL`, `SELECT * FROM t ORDER BY ALL`},
		{keywords.DialectSnowflake, `SELECT * FROM t ORDER BY ALL DESC NULLS LAST`, `SELECT * FROM t ORDER BY ALL DESC NULLS LAST`},
		{keywords.DialectPostgreSQL, `SELECT a FROM t GROUP BY DISTINCT ROLLUP (a, b), CUBE (c)`, `SELECT a FROM t GROUP BY DISTINCT ROLLUP(a, b), CUBE(c)`},
		{keywords.DialectPostgreSQL, `SELECT a FROM t GROUP BY (), a`, `SELECT a FROM t GROUP BY (), a`},
		{keywords.DialectClickHouse, `SELECT a FROM t ORDER BY a DESC COLLATE 'en' WITH FILL`, `SELECT a FROM t ORDER BY a DESC COLLATE 'en' WITH FILL`},
		{keywords.DialectClickHouse, `WITH x + 1 AS y SELECT y`, `WITH x + 1 AS y SELECT y`},
		{keywords.DialectClickHouse, `WITH c (a) AS (SELECT 1) SELECT a FROM c`, `WITH c (a) AS (SELECT 1) SELECT a FROM c`},
		{keywords.DialectMariaDB, `SELECT * FROM t FOR SYSTEM_TIME BETWEEN '2020-01-01' AND NOW()`, `SELECT * FROM t FOR SYSTEM_TIME BETWEEN '2020-01-01' AND NOW()`},
		{keywords.DialectMariaDB, `SELECT * FROM t1, t2 FOR UPDATE OF t1`, `SELECT * FROM t1, t2 FOR UPDATE OF t1`},
		{keywords.DialectGeneric, `SELECT * FROM (VALUES (1), (2) ORDER BY 1 DESC LIMIT 1) AS v(a)`, `SELECT * FROM (VALUES (1), (2) ORDER BY 1 DESC LIMIT 1) v(a)`},
		// SQL Server
		{keywords.DialectSQLServer, `SELECT * FROM t FOR PATH`, `SELECT * FROM t FOR PATH`},
		{keywords.DialectSQLServer, `SELECT * FROM t FOR PATH AS p`, `SELECT * FROM t FOR PATH AS p`},
	}
	norm := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	for _, tc := range cases {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			got := tree.SQL()
			if !strings.EqualFold(norm(got), norm(tc.want)) {
				t.Errorf("SQL() = %q, want %q", got, tc.want)
			}
			formatted, err := gosqlx.FormatWithDialect(tc.sql, gosqlx.DefaultFormatOptions(), tc.dialect)
			if err != nil {
				t.Fatalf("format: %v", err)
			}
			for _, out := range []string{got, formatted} {
				again, err := gosqlx.ParseWithDialect(out, tc.dialect)
				if err != nil {
					t.Fatalf("reparse %q: %v", out, err)
				}
				if a := again.SQL(); a != got {
					t.Errorf("reparse of %q renders %q, want %q", out, a, got)
				}
				ast.ReleaseAST(again)
			}
		})
	}
}
