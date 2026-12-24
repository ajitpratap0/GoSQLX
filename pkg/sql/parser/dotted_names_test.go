// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// TestDottedNamesRecorded parses a name whose delimited part contains a dot
// in every position that keeps delimiters. SQL() must write each one back,
// and the parser must not note a lost delimiter.
func TestDottedNamesRecorded(t *testing.T) {
	const (
		pg     = keywords.DialectPostgreSQL
		my     = keywords.DialectMySQL
		maria  = keywords.DialectMariaDB
		ora    = keywords.DialectOracle
		ch     = keywords.DialectClickHouse
		snow   = keywords.DialectSnowflake
		sqlite = keywords.DialectSQLite
	)
	for _, tc := range []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{pg, `SELECT * FROM t JOIN s."a.b" ON t.x = 1`},
		{pg, `SELECT * FROM ROWS FROM (s."a.b"(1))`},
		{pg, `INSERT INTO s."a.b" (x) VALUES (1)`},
		{pg, `UPDATE s."a.b" SET x = 1`},
		{my, "UPDATE s.`a.b` JOIN u ON u.x = 1 SET y = 1"},
		{pg, `DELETE FROM s."a.b" WHERE x = 1`},
		{pg, `DELETE FROM t USING s."a.b"`},
		{maria, "DELETE HISTORY FROM s.`a.b`"},
		{my, "REPLACE INTO s.`a.b` (x) VALUES (1)"},
		{ora, `INSERT ALL INTO s."a.b" (x) VALUES (1) INTO t (x) VALUES (2) SELECT 1 FROM dual`},
		{ora, `INSERT INTO t (x) VALUES (1) LOG ERRORS INTO s."a.b"`},
		{pg, `CALL s."a.b"(1)`},
		{pg, `CREATE TABLE s."a.b" (x INT)`},
		{pg, `CREATE TABLE t (x INT REFERENCES s."a.b"(x))`},
		{pg, `CREATE TABLE t (x INT, FOREIGN KEY (x) REFERENCES s."a.b"(x))`},
		{pg, `CREATE TABLE t (LIKE s."a.b")`},
		{my, "CREATE TABLE t LIKE s.`a.b`"},
		{snow, `CREATE TABLE t CLONE s."a.b"`},
		{pg, `CREATE TABLE t (x INT) INHERITS (p, s."a.b")`},
		{pg, `CREATE TABLE p PARTITION OF s."a.b" DEFAULT`},
		{pg, `CREATE VIEW s."a.b" AS SELECT 1`},
		{pg, `CREATE MATERIALIZED VIEW s."a.b" AS SELECT 1`},
		{ch, `CREATE MATERIALIZED VIEW v TO s."a.b" AS SELECT 1`},
		{pg, `REFRESH MATERIALIZED VIEW s."a.b"`},
		{sqlite, `CREATE INDEX s."a.b" ON t (x)`},
		{pg, `CREATE INDEX i ON s."a.b" (x)`},
		{pg, `CREATE TRIGGER g AFTER INSERT ON s."a.b" EXECUTE FUNCTION s."f.g"()`},
		{pg, `DROP TABLE t, s."a.b"`},
		{my, "DROP INDEX i ON s.`a.b`"},
		{ora, `DROP MATERIALIZED VIEW LOG ON s."a.b"`},
		{pg, `TRUNCATE TABLE t, s."a.b"`},
		{pg, `ALTER TABLE s."a.b" ADD COLUMN x INT`},
		{my, "ALTER TABLE t RENAME TO s.`a.b`"},
		{my, "ALTER TABLE t EXCHANGE PARTITION p WITH TABLE s.`a.b`"},
		{pg, `ALTER TABLE t ALTER COLUMN x TYPE TEXT COLLATE s."a.b"`},
		{pg, `ALTER POLICY p ON s."a.b" RENAME TO q`},
		{maria, "CREATE SEQUENCE s.`a.b`"},
		{maria, "SELECT NEXT VALUE FOR s.`a.b`"},
		{pg, `MERGE INTO t USING u ON t.x = u.x WHEN MATCHED THEN UPDATE SET s."a.b" = 1`},
		{pg, `MERGE INTO t USING u ON t.x = u.x WHEN MATCHED THEN UPDATE SET (y, s."a.b") = (1, 2)`},
	} {
		tree, err := parser.ParseWithDialect(tc.sql, tc.d)
		if err != nil {
			t.Errorf("%s %s: %v", tc.d, tc.sql, err)
			continue
		}
		if loc, lost := tree.LostNameDelimiter(); lost {
			t.Errorf("%s %s: lost delimiter noted at %v", tc.d, tc.sql, loc)
		}
		got := tree.SQL()
		if !strings.Contains(got, `s."a.b"`) && !strings.Contains(got, "s.`a.b`") {
			t.Errorf("%s %s\n SQL() = %s, want the name as written", tc.d, tc.sql, got)
		}
		ast.ReleaseAST(tree)
	}
}
