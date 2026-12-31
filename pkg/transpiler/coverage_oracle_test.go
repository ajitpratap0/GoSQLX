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

func TestCoverageOracleIndexRefusals(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{"CREATE INDEX i ON t (a) PCTFREE 10", "PCTFREE"},
		{"CREATE INDEX i ON t (a) STORAGE (INITIAL 64K)", "STORAGE"},
		{"CREATE INDEX i ON t (a, b) COMPRESS 1 NOSORT ONLINE", "COMPRESS"},
		{"CREATE INDEX i ON t (a) LOCAL STORE IN (ts1, ts2)", "STORE IN"},
		{"CREATE INDEX i ON t (a) GLOBAL PARTITION BY HASH (a) PARTITIONS 4", "GLOBAL PARTITION BY HASH"},
		{"CREATE TABLE t (a NUMBER, PRIMARY KEY (a) USING INDEX INITRANS 2 ENABLE)", "USING INDEX INITRANS"},
		{"CREATE TABLE t (a NUMBER UNIQUE USING INDEX (CREATE UNIQUE INDEX i ON t (a)) ENABLE)", "USING INDEX (CREATE INDEX)"},
	} {
		coverageOracleRefuses(t, tc.sql, tc.name, dPostgres, dMySQL, dBigQuery, keywords.DialectDuckDB)
	}
}

func coverageOracleRefuses(t *testing.T, sql, name string, targets ...keywords.SQLDialect) {
	t.Helper()
	for _, to := range targets {
		_, err := transpiler.Transpile(sql, dOracle, to)
		var unsupported *transpiler.UnsupportedConstructError
		if !errors.As(err, &unsupported) || !strings.Contains(unsupported.Construct, name) {
			t.Errorf("%s to %s: expected refusal naming %q, got %v", sql, to, name, err)
		}
	}
}

func TestCoverageOracleAlterRefusals(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{"ALTER TABLE t MODIFY (a NOT NULL ENABLE)", "ALTER TABLE MODIFY"},
		{"ALTER TABLE t RENAME PARTITION p TO q", "RENAME PARTITION"},
		{"ALTER TABLE t RENAME SUBPARTITION FOR (1, 'a') TO q", "RENAME SUBPARTITION"},
	} {
		coverageOracleRefuses(t, tc.sql, tc.name, dPostgres, dMySQL, dBigQuery, keywords.DialectDuckDB)
	}
}

func TestCoverageOracleQueryRefusals(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{"SELECT (a - b) DAY(9) TO SECOND FROM t", "DAY TO SECOND"},
		{"SELECT (a - b) YEAR TO MONTH FROM t", "YEAR TO MONTH"},
		{"SELECT * FROM TABLE(/* query */ SELECT nt FROM t)", "TABLE(subquery)"},
		{"SELECT NTH_VALUE(a, 2) FROM LAST OVER (ORDER BY b) FROM t", "NTH_VALUE FROM LAST"},
	} {
		coverageOracleRefuses(t, tc.sql, tc.name, dPostgres, dMySQL, dBigQuery, keywords.DialectDuckDB)
	}
}

func TestCoverageNthValueDirectionTranslation(t *testing.T) {
	const first = "SELECT NTH_VALUE(a, 2) FROM FIRST RESPECT NULLS OVER (ORDER BY b) FROM t"
	const last = "SELECT NTH_VALUE(a, 2) FROM LAST IGNORE NULLS OVER (ORDER BY b) FROM t"
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dOracle, dMySQL, first, "SELECT NTH_VALUE(a, 2) FROM FIRST RESPECT NULLS OVER (ORDER BY CASE WHEN b IS NULL THEN 1 ELSE 0 END, b) FROM t"},
		{dMySQL, dOracle, first, "SELECT NTH_VALUE(a, 2) FROM FIRST RESPECT NULLS OVER (ORDER BY b NULLS FIRST) FROM t"},
		{dOracle, dSnowflake, last, last},
		{dSnowflake, dOracle, last, last},
	} {
		got, err := transpiler.Transpile(tc.sql, tc.from, tc.to)
		if err != nil || got != tc.want {
			t.Errorf("%s to %s: %q, %v", tc.from, tc.to, got, err)
		}
	}
	for _, from := range []keywords.SQLDialect{dMySQL, dSnowflake} {
		_, err := transpiler.Transpile(first, from, dBigQuery)
		var unsupported *transpiler.UnsupportedConstructError
		if !errors.As(err, &unsupported) || !strings.Contains(unsupported.Construct, "NTH_VALUE FROM FIRST") {
			t.Errorf("%s to %s: %v", from, dBigQuery, err)
		}
	}
}

func TestCoverageOracleDMLPartitionRefusals(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{"INSERT INTO t PARTITION (p) VALUES (1)", "DML PARTITION"},
		{"DELETE FROM t PARTITION (p) WHERE a = 1", "DML PARTITION"},
		{"UPDATE t SUBPARTITION FOR (2) SET a = 1", "DML SUBPARTITION FOR"},
		{"INSERT ALL INTO t PARTITION (p) VALUES (a) SELECT a FROM u", "DML PARTITION"},
	} {
		coverageOracleRefuses(t, tc.sql, tc.name, dPostgres, dBigQuery, keywords.DialectDuckDB)
	}
}

func TestCoverageOracleMergeRefusals(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{"MERGE INTO t d USING u s ON (d.id = s.id) WHEN NOT MATCHED THEN INSERT (d.id) VALUES (s.id)", "MERGE INSERT qualified columns"},
		{"MERGE INTO t d USING u s ON (d.id = s.id) WHEN NOT MATCHED THEN INSERT (id) VALUES (s.id) WHERE s.id > 0", "MERGE INSERT WHERE"},
		{"MERGE INTO t d USING u s ON (d.id = s.id) WHEN MATCHED THEN UPDATE SET d.a = s.a DELETE WHERE d.a = 0", "MERGE UPDATE DELETE WHERE"},
	} {
		coverageOracleRefuses(t, tc.sql, tc.name, dPostgres, dBigQuery, keywords.DialectDuckDB)
	}
}

func TestCoverageOracleTableDDLRefusals(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{`CREATE BLOCKCHAIN TABLE t (a NUMBER) NO DROP NO DELETE LOCKED HASHING USING "SHA2_512" VERSION "v1"`, "CREATE BLOCKCHAIN TABLE"},
		{"CREATE TABLE t (a NUMBER) PARTITION BY LIST (a) AUTOMATIC (PARTITION p VALUES (1))", "PARTITION BY LIST AUTOMATIC"},
		{"CREATE TABLE t (a NUMBER ANNOTATIONS (Display 'x'))", "ANNOTATIONS"},
		{"CREATE TABLE t (a NUMBER) ANNOTATIONS (Flag)", "ANNOTATIONS"},
		{"CREATE INDEX i ON t (a) ANNOTATIONS (Flag)", "ANNOTATIONS"},
	} {
		coverageOracleRefuses(t, tc.sql, tc.name, dPostgres, dMySQL, dBigQuery, keywords.DialectDuckDB)
	}
}
