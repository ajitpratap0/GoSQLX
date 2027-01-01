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

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func assertAdministrativeUtility(t *testing.T, dialect keywords.SQLDialect, sql, kind string, unchecked bool) {
	t.Helper()
	tree, err := ParseWithDialect(sql, dialect)
	if err != nil {
		t.Fatalf("parse %q: %v", sql, err)
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		t.Fatalf("parse %q: got %d statements", sql, len(tree.Statements))
	}
	u, ok := tree.Statements[0].(*ast.UtilityStatement)
	if !ok {
		t.Fatalf("parse %q: got %T, want UtilityStatement", sql, tree.Statements[0])
	}
	if u.Kind != kind || !u.Administrative || u.Unchecked != unchecked || u.Pos.Line != 1 || u.Pos.Column != 1 || u.Text == "" {
		t.Errorf("parse %q: got %+v, want %s with Unchecked=%t", sql, u, kind, unchecked)
	}
	if got := len(tree.UncheckedStatements()); (got != 0) != unchecked {
		t.Errorf("parse %q: got %d unchecked statements, want unchecked=%t", sql, got, unchecked)
	}
}

func assertAdministrativeRejection(t *testing.T, dialect keywords.SQLDialect, sql string) {
	t.Helper()
	tree, err := ParseWithDialect(sql, dialect)
	if err == nil {
		ast.ReleaseAST(tree)
		t.Errorf("%s accepted %q", dialect, sql)
	}
}

func TestSQLServerAdministrativeStatements(t *testing.T) {
	for _, tc := range []struct {
		sql, kind string
		unchecked bool
	}{
		{"ALTER AUTHORIZATION ON SCHEMA::s TO dbo", "ALTER AUTHORIZATION", false},
		{"ALTER QUEUE dbo.q WITH ACTIVATION (DROP)", "ALTER QUEUE", false},
		{"ALTER PARTITION FUNCTION pf() MERGE RANGE (100)", "ALTER PARTITION FUNCTION", false},
		{"ALTER EVENT SESSION s ON DATABASE DROP EVENT sqlserver.error_reported", "ALTER EVENT SESSION", false},
		{"CREATE FULLTEXT CATALOG c AS DEFAULT", "CREATE FULLTEXT CATALOG", false},
		{"DROP EVENT SESSION s ON SERVER", "DROP EVENT SESSION", false},
		{"ALTER QUEUE q nonsense", "ALTER QUEUE", true},
		{"ALTER WORKLOAD GROUP g nonsense", "ALTER WORKLOAD GROUP", true},
		{"CREATE ROUTE r nonsense", "CREATE ROUTE", true},
		{"DROP DEFAULT d nonsense", "DROP DEFAULT", true},
	} {
		assertAdministrativeUtility(t, keywords.DialectSQLServer, tc.sql, tc.kind, tc.unchecked)
		assertAdministrativeRejection(t, keywords.DialectSQLite, tc.sql)
		assertAdministrativeRejection(t, keywords.DialectMySQL, tc.sql)
	}
}

func TestSQLServerAdministrativeBoundaries(t *testing.T) {
	sql := "ALTER RESOURCE GOVERNOR\nRECONFIGURE\nALTER ENDPOINT e STATE = STARTED\nSELECT 1"
	tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 3 || len(tree.UncheckedStatements()) != 0 {
		t.Fatalf("got %d statements, unchecked %v", len(tree.Statements), tree.UncheckedStatements())
	}
	for i, want := range []string{"ALTER RESOURCE GOVERNOR", "ALTER ENDPOINT", "SELECT"} {
		if got := tree.Statements[i].TokenLiteral(); got != want {
			t.Errorf("statement %d = %q, want %q", i, got, want)
		}
	}
}

func TestRedshiftAdministrativeStatements(t *testing.T) {
	for _, tc := range []struct {
		sql, kind string
		unchecked bool
	}{
		{"CREATE IDENTITY PROVIDER p TYPE azure NAMESPACE 'n' PARAMETERS '{}'", "CREATE IDENTITY PROVIDER", false},
		{"ALTER IDENTITY PROVIDER p ENABLE", "ALTER IDENTITY PROVIDER", false},
		{"DROP IDENTITY PROVIDER p RESTRICT", "DROP IDENTITY PROVIDER", false},
		{"DESC IDENTITY PROVIDER p", "DESC IDENTITY PROVIDER", false},
		{"ALTER SYSTEM SET data_catalog_auto_mount = on", "ALTER SYSTEM", false},
		{"ALTER MASKING POLICY p USING (a * 0)", "ALTER MASKING POLICY", false},
		{"ALTER PROCEDURE p(int) OWNER TO u", "ALTER PROCEDURE", false},
		{"DROP GROUP g", "DROP GROUP", false},
		{"ALTER GROUP g ADD USER u", "ALTER GROUP", false},
		{"ALTER RLS POLICY p nonsense", "ALTER RLS POLICY", true},
		{"DROP IDENTITY PROVIDER p nonsense", "DROP IDENTITY PROVIDER", true},
	} {
		assertAdministrativeUtility(t, keywords.DialectRedshift, tc.sql, tc.kind, tc.unchecked)
		assertAdministrativeRejection(t, keywords.DialectSQLite, tc.sql)
	}
}

func TestRedshiftAdministrativeTree(t *testing.T) {
	const d = keywords.DialectRedshift
	for _, tc := range []struct {
		sql        string
		dependency ast.RefreshDependencyMode
	}{
		{"REFRESH MATERIALIZED VIEW v CASCADE", ast.RefreshCascade},
		{"REFRESH MATERIALIZED VIEW v RESTRICT", ast.RefreshRestrict},
	} {
		s := utilParseOne(t, d, tc.sql).(*ast.RefreshMaterializedViewStatement)
		if s.DependencyMode != tc.dependency || s.Name != "v" || s.SQL() != tc.sql {
			t.Errorf("%q parsed as %+v, rendering %q", tc.sql, s, s.SQL())
		}
		ast.ReleaseStatements([]ast.Statement{s})
		assertAdministrativeRejection(t, keywords.DialectPostgreSQL, tc.sql)
	}
	const drop = "DROP DATASHARE IF EXISTS d"
	if s := utilParseOne(t, d, drop).(*ast.DatashareStatement); !s.IfExists || s.Name.Name != "d" {
		t.Errorf("%q parsed as %+v", drop, s)
	}
	const desc = "DESC DATASHARE d OF ACCOUNT 'acct' NAMESPACE 'ns'"
	s := utilParseOne(t, d, desc).(*ast.DatashareStatement)
	if s.OriginAccount == nil || s.OriginNamespace == nil || len(s.Children()) != 3 || s.RenderSQL(ast.DDLStyle{}) != desc {
		t.Errorf("%q parsed as %+v", desc, s)
	}
	ast.ReleaseStatements([]ast.Statement{s})
	if s.OriginAccount != nil || s.OriginNamespace != nil {
		t.Errorf("release kept datashare origin: %+v", s)
	}
	assertAdministrativeRejection(t, keywords.DialectPostgreSQL, desc)
}

func TestPostgreSQLAdministrativeStatements(t *testing.T) {
	for _, tc := range []struct {
		sql, kind string
		unchecked bool
	}{
		{"DROP OWNED BY u, SESSION_USER CASCADE", "DROP OWNED", false},
		{"CREATE GROUP g WITH NOLOGIN", "CREATE GROUP", false},
		{"ALTER PUBLICATION p DROP TABLE t", "ALTER PUBLICATION", false},
		{"ALTER SUBSCRIPTION s DISABLE", "ALTER SUBSCRIPTION", false},
		{"ALTER FOREIGN TABLE f DROP COLUMN IF EXISTS c RESTRICT", "ALTER FOREIGN TABLE", false},
		{"ALTER TEXT SEARCH CONFIGURATION c ALTER MAPPING REPLACE simple WITH english_stem", "ALTER TEXT SEARCH CONFIGURATION", false},
		{"ALTER USER MAPPING FOR CURRENT_USER SERVER s OPTIONS (SET a 'b', DROP c)", "ALTER USER MAPPING", false},
		{"ALTER EVENT TRIGGER t ENABLE ALWAYS", "ALTER EVENT TRIGGER", false},
		{"DECLARE c SCROLL CURSOR WITH HOLD FOR SELECT id FROM t", "DECLARE", false},
		{"CREATE DEFAULT CONVERSION c FOR 'LATIN1' TO 'UTF8' FROM iso8859_1_to_utf8", "CREATE DEFAULT CONVERSION", false},
		{"ALTER PUBLICATION p nonsense", "ALTER PUBLICATION", true},
		{"ALTER USER MAPPING FOR u SERVER s OPTIONS (SET a)", "ALTER USER MAPPING", true},
	} {
		assertAdministrativeUtility(t, keywords.DialectPostgreSQL, tc.sql, tc.kind, tc.unchecked)
		assertAdministrativeRejection(t, keywords.DialectSQLite, tc.sql)
	}
	assertAdministrativeUtility(t, keywords.DialectRedshift, "DECLARE c CURSOR FOR SELECT 1", "DECLARE", false)
}

func TestSnowflakeAdministrativeStatements(t *testing.T) {
	for _, tc := range []struct {
		sql, kind string
		unchecked bool
	}{
		{"ALTER TAG t SET PROPAGATE = ON_DEPENDENCY", "ALTER TAG", false},
		{"ALTER STORAGE INTEGRATION i SET ENABLED = TRUE", "ALTER STORAGE INTEGRATION", false},
		{"ALTER ALERT a SUSPEND", "ALTER ALERT", false},
		{"ALTER ICEBERG TABLE t REFRESH 'metadata.json'", "ALTER ICEBERG TABLE", false},
		{"CREATE REPLICATION GROUP g AS REPLICA OF o.a.primary_group", "CREATE REPLICATION GROUP", false},
		{"CREATE OR REPLACE SESSION POLICY p SESSION_UI_IDLE_TIMEOUT_MINS = 45", "CREATE SESSION POLICY", false},
		{"RM @s/incoming PATTERN = '.*[.]csv'", "RM", false},
		{"ALTER ROW ACCESS POLICY p nonsense", "ALTER ROW ACCESS POLICY", true},
		{"CREATE CONNECTION c nonsense", "CREATE CONNECTION", true},
		{"RM @s nonsense", "RM", true},
	} {
		assertAdministrativeUtility(t, keywords.DialectSnowflake, tc.sql, tc.kind, tc.unchecked)
		assertAdministrativeRejection(t, keywords.DialectPostgreSQL, tc.sql)
	}
}

func TestSnowflakeAdministrativeTree(t *testing.T) {
	const d = keywords.DialectSnowflake
	const routine = `DESC FUNCTION "Routine"(NUMBER(12, 2), VARCHAR)`
	s := utilParseOne(t, d, routine).(*ast.DescribeStatement)
	if s.ObjectKind != "FUNCTION" || s.Details == nil || s.Details.Name.Name != "Routine" ||
		len(s.Details.ParameterTypes) != 2 || len(s.Children()) != 1 || s.SQL() != `DESC FUNCTION "Routine"(NUMBER(12,2), VARCHAR)` {
		t.Errorf("%q parsed as %+v, rendering %q", routine, s, s.SQL())
	}
	ast.ReleaseStatements([]ast.Statement{s})
	if s.Details != nil {
		t.Fatal("release kept DESCRIBE details")
	}
	table := utilParseOne(t, d, "DESCRIBE TABLE t TYPE = STAGE").(*ast.DescribeStatement)
	if table.Details == nil || table.Details.TableType != "STAGE" {
		t.Errorf("missing DESCRIBE TABLE type: %+v", table)
	}
	ast.ReleaseStatements([]ast.Statement{table})
	txn := utilParseOne(t, d, "DESCRIBE TRANSACTION 1").(*ast.DescribeStatement)
	if txn.ObjectKind != "TRANSACTION" || txn.Source == nil || len(txn.Children()) != 1 {
		t.Errorf("missing DESCRIBE TRANSACTION ID: %+v", txn)
	}
	ast.ReleaseStatements([]ast.Statement{txn})
	const trunc = "TRUNCATE MATERIALIZED VIEW IF EXISTS s.v"
	mv := utilParseOne(t, d, trunc).(*ast.TruncateStatement)
	if !mv.MaterializedView || !mv.IfExists || len(mv.Tables) != 1 || mv.SQL() != trunc {
		t.Errorf("%q parsed as %+v, rendering %q", trunc, mv, mv.SQL())
	}
	ast.ReleaseStatements([]ast.Statement{mv})
	if mv.MaterializedView {
		t.Fatal("release kept TRUNCATE MATERIALIZED VIEW flag")
	}
	for _, sql := range []string{routine, "DESCRIBE TABLE t TYPE = STAGE", "DESCRIBE TRANSACTION 1", trunc} {
		assertAdministrativeRejection(t, keywords.DialectPostgreSQL, sql)
	}
}

func TestOracleAdministrativeStatements(t *testing.T) {
	for _, tc := range []struct {
		sql, kind string
		unchecked bool
	}{
		{"ALTER AUDIT POLICY p DROP ACTIONS SELECT ON t", "ALTER AUDIT POLICY", false},
		{"CREATE AUDIT POLICY p ACTIONS ALL", "CREATE AUDIT POLICY", false},
		{"ADMINISTER KEY MANAGEMENT SET KEYSTORE CLOSE", "ADMINISTER KEY MANAGEMENT", false},
		{"ALTER LOCKDOWN PROFILE p DISABLE OPTION ALL", "ALTER LOCKDOWN PROFILE", false},
		{"ALTER DISKGROUP d MOUNT FORCE", "ALTER DISKGROUP", false},
		{"ALTER PUBLIC SYNONYM s COMPILE", "ALTER PUBLIC SYNONYM", false},
		{"CREATE MATERIALIZED ZONEMAP z ON t (a, b)", "CREATE MATERIALIZED ZONEMAP", false},
		{"ASSOCIATE STATISTICS WITH PACKAGES p DEFAULT SELECTIVITY 10", "ASSOCIATE STATISTICS", false},
		{"CREATE FLASHBACK ARCHIVE f TABLESPACE t RETENTION 1 DAY", "CREATE FLASHBACK ARCHIVE", false},
		{"ALTER DIMENSION d DROP ATTRIBUTE a", "ALTER DIMENSION", false},
		{"ALTER INMEMORY JOIN GROUP g ADD (t (a))", "ALTER INMEMORY JOIN GROUP", false},
		{"ALTER AUDIT POLICY p nonsense", "ALTER AUDIT POLICY", true},
		{"ALTER DISKGROUP d nonsense", "ALTER DISKGROUP", true},
	} {
		assertAdministrativeUtility(t, keywords.DialectOracle, tc.sql, tc.kind, tc.unchecked)
		assertAdministrativeRejection(t, keywords.DialectPostgreSQL, tc.sql)
	}
}

func TestOracleAdministrativeTableTree(t *testing.T) {
	const d = keywords.DialectOracle
	const inMemory = `ALTER TABLE t INMEMORY MEMCOMPRESS FOR QUERY HIGH PRIORITY HIGH DISTRIBUTE BY PARTITION FOR SERVICE "Service" DUPLICATE ALL (a) NO INMEMORY (b)`
	s := utilParseOne(t, d, inMemory).(*ast.AlterStatement)
	op := s.Operation.(*ast.AlterTableOperation)
	if op.Type != ast.AlterInMemory || op.Oracle == nil || len(op.Children()) != 1 || len(op.Oracle.InMemory) != 2 || len(op.Oracle.Children()) != 3 {
		t.Fatalf("INMEMORY did not produce typed options: %+v", op)
	}
	c := op.Oracle.InMemory[0]
	if c.Compression != "MEMCOMPRESS FOR QUERY HIGH" || c.Priority != "HIGH" || c.Distribution != "BY PARTITION" ||
		c.ServiceName.Name != "Service" || c.Duplication != "DUPLICATE ALL" || !op.Oracle.InMemory[1].Disabled || s.SQL() != inMemory {
		t.Errorf("INMEMORY options %+v, rendering %q", c, s.SQL())
	}
	ast.ReleaseStatements([]ast.Statement{s})
	if op.Oracle != nil {
		t.Fatal("release kept Oracle options")
	}

	const flashback = `ALTER TABLE t FLASHBACK ARCHIVE "Archives"`
	s = utilParseOne(t, d, flashback).(*ast.AlterStatement)
	op = s.Operation.(*ast.AlterTableOperation)
	if op.Type != ast.AlterFlashbackArchive || op.Oracle == nil || op.Oracle.FlashbackArchive.Name != "Archives" || s.SQL() != flashback {
		t.Errorf("FLASHBACK ARCHIVE options %+v, rendering %q", op, s.SQL())
	}
	ast.ReleaseStatements([]ast.Statement{s})
	for _, sql := range []string{inMemory, flashback, "ALTER TABLE t NO INMEMORY", "ALTER TABLE t NO FLASHBACK ARCHIVE"} {
		assertAdministrativeRejection(t, keywords.DialectPostgreSQL, sql)
		assertAdministrativeRejection(t, keywords.DialectSnowflake, sql)
	}
}

func TestMySQLAdministrativeStatements(t *testing.T) {
	for _, tc := range []struct {
		sql, kind string
		unchecked bool
	}{
		{"ALTER EVENT e DISABLE", "ALTER EVENT", false},
		{"ALTER EVENT e ON SCHEDULE EVERY 2 DAY RENAME TO e2 ENABLE", "ALTER EVENT", false},
		{"ALTER PROCEDURE p SQL SECURITY INVOKER COMMENT 'x'", "ALTER PROCEDURE", false},
		{"ALTER FUNCTION f READS SQL DATA", "ALTER FUNCTION", false},
		{"CREATE LOGFILE GROUP g ADD UNDOFILE 'u.dat' ENGINE = NDB", "CREATE LOGFILE GROUP", false},
		{"ALTER EVENT e nonsense", "ALTER EVENT", true},
		{"ALTER PROCEDURE p nonsense", "ALTER PROCEDURE", true},
		{"CREATE LOGFILE GROUP g nonsense", "CREATE LOGFILE GROUP", true},
	} {
		assertAdministrativeUtility(t, keywords.DialectMySQL, tc.sql, tc.kind, tc.unchecked)
		assertAdministrativeRejection(t, keywords.DialectSQLite, tc.sql)
	}
	assertAdministrativeUtility(t, keywords.DialectMariaDB, "ALTER EVENT e DISABLE ON SLAVE", "ALTER EVENT", false)
	assertAdministrativeUtility(t, keywords.DialectMariaDB, "ALTER EVENT e DISABLE ON REPLICA", "ALTER EVENT", true)
	assertAdministrativeRejection(t, keywords.DialectMariaDB, "CREATE LOGFILE GROUP g ADD UNDOFILE 'u.dat' ENGINE = NDB")
}

func TestMySQLAdministrativeTree(t *testing.T) {
	const mysql = keywords.DialectMySQL
	for _, sql := range []string{"RESIGNAL", "RESIGNAL declared_condition", "RESIGNAL SQLSTATE VALUE '45000' SET MESSAGE_TEXT = 'context'"} {
		s := utilParseOne(t, mysql, sql).(*ast.SignalStatement)
		if !s.Resignal || s.SQL() != sql {
			t.Errorf("%q parsed as %+v, rendering %q", sql, s, s.SQL())
		}
		if sql != "RESIGNAL" && len(s.Children()) != 1 {
			t.Errorf("%q lost its condition name or diagnostic child", sql)
		}
		ast.ReleaseStatements([]ast.Statement{s})
		assertAdministrativeRejection(t, keywords.DialectPostgreSQL, sql)
	}
	const explain = "EXPLAIN FORMAT = JSON FOR CONNECTION 1"
	for _, d := range []keywords.SQLDialect{mysql, keywords.DialectMariaDB} {
		s := utilParseOne(t, d, explain).(*ast.ExplainStatement)
		if s.ConnectionFormat != "JSON" || s.ConnectionID == nil || len(s.Children()) != 1 || s.SQL() != explain {
			t.Errorf("%q parsed as %+v, rendering %q", explain, s, s.SQL())
		}
		ast.ReleaseStatements([]ast.Statement{s})
		if s.ConnectionID != nil {
			t.Fatal("release kept EXPLAIN connection ID")
		}
	}
	assertAdministrativeRejection(t, keywords.DialectPostgreSQL, explain)
}
