// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// TestTranspileRefusesParityBoundForms pins issue #1041. The parsers keep
// accepting these forms under every dialect for parity with v1.18, so the
// target re-parse cannot catch them; the hazard tables must. Every refused
// row is an output the target engine rejected (PostgreSQL 17, MySQL 8.4,
// MariaDB 11, SQL Server, Oracle 23ai, ClickHouse, SQLite 3.54).
func TestTranspileRefusesParityBoundForms(t *testing.T) {
	refused := []struct {
		sql      string
		from, to keywords.SQLDialect
		name     string // a word of UnsupportedConstructError.Construct
	}{
		// Oracle SET UNUSED: syntax error in PostgreSQL and SQL Server.
		{"ALTER TABLE t SET UNUSED COLUMN c", ora, pg, "SET UNUSED"},
		{"ALTER TABLE t SET UNUSED COLUMN c", ora, ms, "SET UNUSED"},
		{"ALTER TABLE t SET UNUSED (c1, c2)", ora, pg, "SET UNUSED"},
		{"ALTER TABLE t SET UNUSED (c1, c2)", ora, ms, "SET UNUSED"},
		{"ALTER TABLE t SET UNUSED COLUMN c CASCADE CONSTRAINTS", ora, pg, "SET UNUSED"},
		{"ALTER TABLE t ADD d INT, SET UNUSED COLUMN c", ora, pg, "SET UNUSED"},
		// Sequence option spellings (ORA-03049 / ORA-02286, syntax errors).
		{"CREATE SEQUENCE s NO MINVALUE", mar, ora, "NO MINVALUE"},
		{"CREATE SEQUENCE s NO MAXVALUE", mar, ora, "NO MAXVALUE"},
		{"CREATE SEQUENCE s NO MINVALUE", pg, ora, "NO MINVALUE"},
		{"CREATE SEQUENCE s START WITH 1 INCREMENT BY 1 NO MINVALUE NO MAXVALUE NO CYCLE", pg, ora, "NO MINVALUE"},
		{"CREATE SEQUENCE s NO CYCLE", pg, ora, "NO CYCLE"},
		{"CREATE SEQUENCE s NO CYCLE", pg, mar, "NO CYCLE"},
		{"CREATE SEQUENCE s NO CACHE", ms, ora, "NO CACHE"},
		{"CREATE SEQUENCE s NO CACHE", ms, pg, "NO CACHE"},
		{"CREATE SEQUENCE s NO CACHE", ms, mar, "NO CACHE"},
		{"CREATE SEQUENCE s NOCYCLE", mar, pg, "NOCYCLE"},
		{"CREATE SEQUENCE s NO CYCLE", mar, ms, "NOCYCLE"},
		{"CREATE SEQUENCE s NOCACHE", mar, pg, "NOCACHE"},
		{"CREATE SEQUENCE s NOCACHE", mar, ms, "NOCACHE"},
		{"CREATE SEQUENCE s NOMINVALUE", ora, pg, "NOMINVALUE"},
		{"CREATE SEQUENCE s NOMAXVALUE", ora, ms, "NOMAXVALUE"},
		{"CREATE SEQUENCE s START WITH 1 NOCACHE NOCYCLE", ora, pg, "NOCACHE"},
		{"ALTER SEQUENCE s NOCACHE", ora, pg, "NOCACHE"},
		{"ALTER SEQUENCE s NO MINVALUE", pg, ora, "NO MINVALUE"},
		{"ALTER SEQUENCE s NO MINVALUE", mar, ora, "NO MINVALUE"},
		// Column-list CREATE TABLE AS: SQLite 3.54 rejects it.
		{"CREATE TABLE c (id, v) AS SELECT 1, 2", pg, sl, "CREATE TABLE"},
		{"CREATE TABLE c (id, v) AS SELECT 1, 2 FROM dual", ora, sl, "CREATE TABLE"},
		// Index kinds and options of one engine (COLUMNSTORE kinds are
		// gated by the parsers).
		{"CREATE BITMAP INDEX i ON t (c)", ora, pg, "BITMAP"},
		{"CREATE BITMAP INDEX i ON t (c)", ora, ms, "BITMAP"},
		{"CREATE FULLTEXT INDEX i ON t (c)", my, pg, "FULLTEXT"},
		{"CREATE FULLTEXT INDEX i ON t (c)", my, ms, "FULLTEXT"},
		{"CREATE SPATIAL INDEX i ON t (c)", my, ora, "SPATIAL"},
		{"CREATE CLUSTERED INDEX i ON t (c)", ms, pg, "CLUSTERED"},
		{"CREATE NONCLUSTERED INDEX i ON t (c)", ms, my, "NONCLUSTERED"},
		{"CREATE INDEX i ON t (c) COMMENT 'x'", my, pg, "COMMENT"},
		{"CREATE INDEX i ON t (c) COMMENT 'x'", my, ora, "COMMENT"},
		{"CREATE INDEX i ON t (c) COMMENT 'x'", my, ch, "COMMENT"},
		{"CREATE INDEX i ON t (c) INVISIBLE", my, pg, "INVISIBLE"},
		{"CREATE INDEX i ON t (c) INVISIBLE", ora, ms, "INVISIBLE"},
		{"CREATE INDEX i ON t (c) VISIBLE", my, pg, "VISIBLE"},
		{"CREATE INDEX i ON t (c) LOCAL", ora, pg, "LOCAL"},
		{"CREATE INDEX i ON t (c) LOCAL", ora, my, "LOCAL"},
		// Oracle table compression.
		{"CREATE TABLE c (id INT) COMPRESS", ora, pg, "COMPRESS"},
		{"CREATE TABLE c (id INT) COMPRESS", ora, my, "COMPRESS"},
		{"CREATE TABLE c (id INT) COMPRESS", ora, mar, "COMPRESS"},
		{"CREATE TABLE c (id INT) COMPRESS", ora, sl, "COMPRESS"},
		{"CREATE TABLE c (id INT) COMPRESS", ora, ms, "COMPRESS"},
		{"CREATE TABLE c (id INT) COMPRESS", ora, ch, "COMPRESS"},
		{"CREATE TABLE c (id INT) NOCOMPRESS", ora, pg, "NOCOMPRESS"},
		// View check options.
		{"CREATE VIEW v AS SELECT c FROM t WITH CHECK OPTION", pg, sl, "CHECK OPTION"},
		{"CREATE VIEW v AS SELECT c FROM t WITH CHECK OPTION", my, ch, "CHECK OPTION"},
		{"CREATE VIEW v AS SELECT c FROM t WITH LOCAL CHECK OPTION", pg, ora, "CHECK OPTION"},
		{"CREATE VIEW v AS SELECT c FROM t WITH CASCADED CHECK OPTION", pg, ms, "CHECK OPTION"},
		// IN (VALUES ...): ORA-63813 on Oracle 23ai, a syntax error in SQL Server.
		{"SELECT c FROM t WHERE c IN (VALUES (1), (2))", pg, ora, "VALUES"},
		{"SELECT c FROM t WHERE c IN (VALUES (1), (2))", pg, ms, "VALUES"},
		{"SELECT c FROM t WHERE c NOT IN (VALUES (1), (2))", sl, ora, "VALUES"},
		// GROUP BY ALL needs Oracle 23ai; the supported Oracle target is 19c,
		// as for QUALIFY. The Oracle parser still accepts it (23ai grammar).
		{"SELECT a, COUNT(*) FROM t GROUP BY ALL", sf, ora, "GROUP BY ALL"},
		{"SELECT a, COUNT(*) FROM t GROUP BY ALL", ch, ora, "GROUP BY ALL"},
	}
	for _, tc := range refused {
		wantRefusal(t, tc.sql, tc.from, tc.to, tc.name)
		// The parsers' verdicts are not what changed: the source dialect and
		// the target dialect both still accept the form.
		for _, d := range []keywords.SQLDialect{tc.from, tc.to} {
			tree, perr := parser.ParseWithDialect(tc.sql, d)
			if perr != nil {
				t.Errorf("%s: ParseWithDialect(%q) = %v; the parser verdict must stay as on main", d, tc.sql, perr)
				continue
			}
			ast.ReleaseAST(tree)
		}
	}
}

// TestTranspileKeepsEngineAcceptedForms pins the pairs where the target
// engine accepted the same output, so the #1041 tables do not over-refuse.
func TestTranspileKeepsEngineAcceptedForms(t *testing.T) {
	kept := []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{"CREATE SEQUENCE s NO MINVALUE", mar, pg, "CREATE SEQUENCE s NO MINVALUE"},
		{"CREATE SEQUENCE s NO MAXVALUE", mar, ms, "CREATE SEQUENCE s NO MAXVALUE"},
		{"CREATE SEQUENCE s NO MINVALUE", pg, mar, "CREATE SEQUENCE s NO MINVALUE"},
		{"CREATE SEQUENCE s NO CYCLE", pg, ms, "CREATE SEQUENCE s NO CYCLE"},
		{"CREATE SEQUENCE s NO CYCLE", mar, ora, "CREATE SEQUENCE s NOCYCLE"},
		{"CREATE SEQUENCE s NOCACHE", mar, ora, "CREATE SEQUENCE s NOCACHE"},
		{"CREATE SEQUENCE s NOMINVALUE", ora, mar, "CREATE SEQUENCE s NOMINVALUE"},
		{"CREATE SEQUENCE s CACHE 5", pg, ora, "CREATE SEQUENCE s CACHE 5"},
		{"CREATE TABLE c (id, v) AS SELECT 1, 2", pg, ora, "CREATE TABLE c (id, v) AS SELECT 1, 2 FROM DUAL"},
		{"CREATE TABLE c (id, v) AS SELECT 1, 2 FROM dual", ora, pg, "CREATE TABLE c (id, v) AS SELECT 1, 2"},
		{"CREATE INDEX i ON t (c) COMMENT 'x'", my, mar, "CREATE INDEX i ON t (c) COMMENT 'x'"},
		{"CREATE INDEX i ON t (c) INVISIBLE", my, ora, "CREATE INDEX i ON t (c) INVISIBLE"},
		{"CREATE INDEX i ON t (c) INVISIBLE", ora, my, "CREATE INDEX i ON t (c) INVISIBLE"},
		{"CREATE INDEX i ON t (c) VISIBLE", ora, mar, "CREATE INDEX i ON t (c) VISIBLE"},
		{"CREATE FULLTEXT INDEX i ON t (c)", my, mar, "CREATE FULLTEXT INDEX i ON t (c)"},
		{"CREATE VIEW v AS SELECT c FROM t WITH CHECK OPTION", pg, ms, "CREATE VIEW v AS SELECT c FROM t WITH CHECK OPTION"},
		{"CREATE VIEW v AS SELECT c FROM t WITH CHECK OPTION", pg, ora, "CREATE VIEW v AS SELECT c FROM t WITH CHECK OPTION"},
		{"CREATE VIEW v AS SELECT c FROM t WITH LOCAL CHECK OPTION", pg, my, "CREATE VIEW v AS SELECT c FROM t WITH LOCAL CHECK OPTION"},
		{"CREATE VIEW v AS SELECT c FROM t WITH CASCADED CHECK OPTION", my, pg, "CREATE VIEW v AS SELECT c FROM t WITH CASCADED CHECK OPTION"},
		{"SELECT c FROM t WHERE c IN (VALUES (1), (2))", pg, sl, "SELECT c FROM t WHERE c IN (VALUES (1), (2))"},
		{"SELECT c FROM t WHERE c IN (VALUES (1), (2))", pg, ch, "SELECT c FROM t WHERE c IN (VALUES (1), (2))"},
		{"SELECT a, COUNT(*) FROM t GROUP BY ALL", sf, ch, "SELECT a, COUNT(*) FROM t GROUP BY ALL"},
		{"SELECT a, COUNT(*) FROM t GROUP BY ALL", ch, sf, "SELECT a, COUNT(*) FROM t GROUP BY ALL"},
		// DROP SEQUENCE lists names, and ALTER SEQUENCE RENAME / OWNER /
		// SET SCHEMA names a target: a sequence called nocache or nocycle
		// is not an option.
		{"DROP SEQUENCE s1, nocache", ora, pg, "DROP SEQUENCE s1, nocache"},
		{"DROP SEQUENCE nocycle", pg, ms, "DROP SEQUENCE nocycle"},
		{"DROP SEQUENCE IF EXISTS s1, nocycle", pg, ms, "DROP SEQUENCE IF EXISTS s1, nocycle"},
		{"ALTER SEQUENCE s RENAME TO nocache", pg, ms, "ALTER SEQUENCE s RENAME TO nocache"},
		{"ALTER SEQUENCE s SET SCHEMA nocycle", pg, ms, "ALTER SEQUENCE s SET SCHEMA nocycle"},
		// The source dialect itself is never refused.
		{"ALTER TABLE t SET UNUSED COLUMN c", ora, ora, "ALTER TABLE t SET UNUSED COLUMN c"},
		{"SELECT a, COUNT(*) FROM t GROUP BY ALL", ora, ora, "SELECT a, COUNT(*) FROM t GROUP BY ALL"},
	}
	for _, tc := range kept {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.want)
	}
}

// TestTranspileSnowflakeDDL covers forms outside Snowflake's documented
// grammar (#1044). GoSQLX can reparse a MySQL secondary key as another
// column in the Snowflake dialect. These are not live engine tests.
func TestTranspileSnowflakeDDL(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		from keywords.SQLDialect
		name string
	}{
		{"CREATE TABLE sales (order_id INT, KEY k (order_id) COMMENT 'lookup')", my, "KEY"},
		{"CREATE TABLE sales (order_id INT, INDEX k (order_id))", my, "INDEX"},
		{"CREATE TABLE sales (order_id INT, KEY k (order_id))", mar, "KEY"},
		{"CREATE TABLE x (title TEXT, FULLTEXT ix (title))", my, "FULLTEXT"},
		{"CREATE TABLE x (title TEXT, FULLTEXT KEY ix (title))", mar, "FULLTEXT"},
		{"CREATE TABLE x (g GEOMETRY NOT NULL, SPATIAL INDEX ix (g))", my, "SPATIAL"},
		{"CREATE TABLE x (g GEOMETRY NOT NULL, SPATIAL ix (g))", mar, "SPATIAL"},
		{"CREATE SEQUENCE order_ids NO MINVALUE", pg, "NO MINVALUE"},
		{"CREATE SEQUENCE order_ids NO MINVALUE", mar, "NO MINVALUE"},
		{"CREATE SEQUENCE IF NOT EXISTS sales.order_ids START WITH 5 no /* gap */ minvalue", pg, "NO MINVALUE"},
		{"ALTER SEQUENCE order_ids NO MINVALUE", pg, "NO MINVALUE"},
		{"ALTER TABLE sales SET UNUSED COLUMN legacy_id", ora, "SET UNUSED"},
		{"ALTER TABLE sales SET UNUSED (legacy_id, legacy_date)", ora, "SET UNUSED"},
	} {
		uc := wantRefusal(t, tc.sql, tc.from, sf, tc.name)
		if uc != nil && (strings.Contains(uc.Hint, "DROP COLUMN") || strings.Contains(uc.Hint, "NOMINVALUE")) {
			t.Errorf("%q: unsafe Snowflake suggestion %q", tc.sql, uc.Hint)
		}
	}

	for _, tc := range []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"CREATE TABLE sales (order_id INT, PRIMARY KEY (order_id))", my, sf},
		{"CREATE TABLE x (title TEXT, FULLTEXT KEY ix (title))", my, mar},
		{"CREATE TABLE x (g GEOMETRY NOT NULL, SPATIAL INDEX ix (g))", mar, my},
		{"CREATE TABLE sales (key INT)", my, sf},
		{"CREATE TABLE sales (order_id INT, KEY k (order_id) COMMENT 'lookup')", my, mar},
		{"CREATE SEQUENCE order_ids START WITH 1 INCREMENT BY 2", pg, sf},
		{`CREATE SEQUENCE "NO MINVALUE"`, pg, sf},
		{"ALTER TABLE sales ADD COLUMN legacy_id INT", pg, sf},
	} {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.sql)
	}
}
