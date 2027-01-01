// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

func TestCoverageMySQLMariaDBNamedRefusals(t *testing.T) {
	my, maria, pg := keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectPostgreSQL
	for _, c := range []struct {
		from, to keywords.SQLDialect
		sql      string
		name     string
	}{
		{my, pg, "CREATE TABLE t (id int UNIQUE KEY)", "column UNIQUE KEY"},
		{maria, pg, "CREATE TABLE t (a int, FOREIGN KEY fk (a) REFERENCES p(a))", "FOREIGN KEY index name"},
		{my, maria, "CREATE TABLE t (a int COLUMN_FORMAT DYNAMIC STORAGE MEMORY)", "COLUMN_FORMAT"},
		{my, pg, "CREATE TABLE t (a int) PARTITION BY RANGE (a) (PARTITION p VALUES LESS THAN (4) COMMENT 'p')", "PARTITION COMMENT"},
		{my, maria, "CREATE TABLE a TABLE b", "TABLE query"},
		{my, pg, "CREATE INDEX i USING BTREE ON t (a)", "CREATE INDEX USING before ON"},
		{maria, pg, "CREATE FULLTEXT INDEX i ON t (a) WITH PARSER ngram", "WITH PARSER"},
		{my, maria, "DROP INDEX i ON t ALGORITHM INPLACE", "DROP INDEX ALGORITHM"},
		{my, maria, "DROP INDEX i ON t LOCK NONE", "DROP INDEX LOCK"},
		{my, pg, "DROP TABLES IF EXISTS a, b", "DROP TABLES"},
		{maria, pg, "ALTER TABLE t ADD (a INT, KEY k (a))", "ALTER TABLE ADD"},
		{maria, pg, "ALTER TABLE t ADD COLUMN a INT REMOVE PARTITIONING", "ALTER TABLE REMOVE PARTITIONING"},
		{maria, pg, "ALTER TABLE t RENAME = u", "ALTER TABLE RENAME ="},
		{maria, pg, "ALTER TABLE t STATS_AUTO_RECALC DEFAULT", "STATS_AUTO_RECALC"},
		{my, maria, "ALTER TABLE t ALTER COLUMN c SET INVISIBLE", "SET INVISIBLE"},
		{my, pg, "ALTER TABLE t", "ALTER TABLE without an action"},
		{maria, pg, "INSERT INTO t VALUE (1)", "INSERT VALUE"},
		{my, pg, "INSERT INTO t (t.a) SELECT 1", "qualified INSERT column"},
		{my, pg, "INSERT INTO t SET a := 1", "INSERT SET :="},
		{my, maria, "INSERT INTO t TABLE u", "TABLE query"},
		{maria, keywords.DialectSQLite, "REPLACE LOW_PRIORITY INTO t SET a = 1", "REPLACE LOW_PRIORITY"},
		{maria, keywords.DialectSQLite, "REPLACE INTO t PARTITION (p0) VALUES (1)", "REPLACE PARTITION"},
		{maria, pg, "DELETE FROM t . *, u USING t JOIN u ON t.a = u.a", "DELETE target .*"},
		{maria, pg, "UPDATE t FORCE KEY FOR JOIN (i) SET a = 1", "UPDATE index hint"},
		{maria, pg, "SELECT CHAR(77,121 USING utf8mb4)", "CHAR(... USING"},
		{my, pg, "SELECT CONVERT(a, CHAR(3) CHARACTER SET latin1)", "CHAR CHARACTER SET"},
		{my, pg, "SELECT COUNT(DISTINCT a,b) FROM t", "COUNT(DISTINCT multiple expressions)"},
		{my, pg, "SELECT AVG(DISTINCT /* quantifier */ ALL a) FROM t", "AVG(DISTINCT ALL)"},
		{maria, pg, `SELECT N'a' 'b' "c"`, "adjacent MySQL string literals"},
		{my, maria, "SELECT 1 UNION TABLE t", "TABLE query"},
		{my, maria, "VALUES ROW(1) INTO OUTFILE '/tmp/a.txt'", "VALUES ROW ... INTO"},
		{my, pg, "TABLE t ORDER BY a LIMIT 1 INTO OUTFILE '/tmp/a.txt'", "INTO OUTFILE"},
		{my, pg, "(SELECT 1 UNION ALL (SELECT 2) ORDER BY 1 LIMIT 1) ORDER BY 1", "outer query tail"},
	} {
		t.Run(c.sql, func(t *testing.T) {
			out, err := transpiler.Transpile(c.sql, c.from, c.to)
			var refusal *transpiler.UnsupportedConstructError
			if !errors.As(err, &refusal) || !strings.Contains(refusal.Construct, c.name) {
				t.Errorf("%s -> %s = %q, %v; want named refusal for %q", c.from, c.to, out, err, c.name)
			}
		})
	}
}

func TestCoverageMySQLMariaDBSharedTranslation(t *testing.T) {
	for _, sql := range []string{
		"CREATE TABLE t (a INT, FOREIGN KEY fk (a) REFERENCES p (a))",
		"INSERT INTO t SET a := 1, b = DEFAULT",
		"SELECT AVG(DISTINCT ALL a), CONVERT(x, CHAR(3) CHARSET utf8mb4) FROM t",
		`SELECT N'a' 'b' "c"`,
		"(SELECT 1 UNION ALL (SELECT 2) ORDER BY 1 LIMIT 1) ORDER BY 1",
	} {
		t.Run(sql, func(t *testing.T) {
			out, err := transpiler.Transpile(sql, keywords.DialectMySQL, keywords.DialectMariaDB)
			if err != nil || out != sql {
				t.Errorf("MySQL -> MariaDB = %q, %v; want %q", out, err, sql)
			}
		})
	}
}

// MariaDB has no TABLE statement.
func TestTranspileMySQLTableStatement(t *testing.T) {
	my := keywords.DialectMySQL
	for _, c := range []struct {
		to   keywords.SQLDialect
		want string
	}{
		{keywords.DialectMariaDB, "SELECT * FROM `a b`.t ORDER BY x LIMIT 2"},
		{keywords.DialectPostgreSQL, `SELECT * FROM "a b".t ORDER BY x NULLS FIRST LIMIT 2`},
		{keywords.DialectSQLServer, "SELECT TOP 2 * FROM [a b].t ORDER BY x"},
	} {
		if out, err := transpiler.Transpile("TABLE `a b`.t ORDER BY x LIMIT 2", my, c.to); err != nil || out != c.want {
			t.Errorf("%s: %q, %v; want %q", c.to, out, err, c.want)
		}
	}
}
