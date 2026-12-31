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
