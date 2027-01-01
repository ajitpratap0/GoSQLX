// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestSQLServerOmittedSchemaRefused(t *testing.T) {
	// PostgreSQL accepts three-part names, so the missing schema matters.
	for _, sql := range []string{
		"SELECT id FROM db..t",
		"TRUNCATE TABLE db..t",
		"DROP TABLE db..t",
		"CREATE TABLE db..t (id INT)",
		"CREATE INDEX ix ON db..t (id)",
	} {
		for _, to := range []keywords.SQLDialect{dPostgres, dMySQL, dBigQuery, dRedshift} {
			wantRefusal(t, sql, dSQLServer, to, "..t")
		}
	}
}

func TestParenthesizedJoinAliasTargets(t *testing.T) {
	const join = "SELECT j.id FROM (a JOIN b USING (id)) AS j WHERE j.id = 1"
	const translated = "SELECT j.id FROM (a INNER JOIN b USING (id)) j WHERE j.id = 1"
	wantTranspiled(t, join, dPostgres, dSQLite, translated)
	wantTranspiled(t, join, dSQLite, dPostgres, translated)
	for _, from := range []keywords.SQLDialect{dPostgres, dSQLite} {
		wantRefusal(t, join, from, dMySQL, "alias after a parenthesized join")
	}
}

func TestDialectCoveragePreserved(t *testing.T) {
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		sql      string
	}{
		{dMySQL, dMariaDB, "SELECT CHAR(n USING utf8mb4) FROM t"},
		{dMySQL, dMariaDB, "SELECT CHAR(n USING cs) FROM t"},
		{dBigQuery, dClickHouse, "SELECT offset, values FROM t"},
		{dSQLServer, dPostgres, "SELECT start AS start, window AS window FROM t"},
		{dClickHouse, dGeneric, "CREATE TABLE t (a UInt8) ENGINE=MergeTree() ORDER BY a"},
		{dClickHouse, dGeneric, "CREATE TABLE t (k UInt64, v String) ENGINE=Join(ANY, LEFT, k)"},
		{dClickHouse, dGeneric, "CREATE TABLE t (a UInt8) ENGINE=Distributed('cluster', currentDatabase(), t, rand())"},
		{dClickHouse, dGeneric, "CREATE TABLE t (a UInt8) ENGINE=S3(c, filename = currentDatabase() || 'x')"},
		{dClickHouse, dGeneric, "CREATE TABLE t (a UInt8) ENGINE=ReplicatedMergeTree('/a/' || currentDatabase(), 'r') ORDER BY a"},
	} {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.sql)
	}
}

func TestMultiColumnCountDistinctRefused(t *testing.T) {
	for _, from := range []keywords.SQLDialect{dMySQL, dMariaDB} {
		for _, to := range []keywords.SQLDialect{dSQLite, dOracle} {
			wantRefusal(t, "SELECT COUNT(DISTINCT a, b) FROM t", from, to, "COUNT(DISTINCT multiple expressions)")
		}
	}
}

func TestDialectCoverageRefusals(t *testing.T) {
	for _, tc := range []struct {
		from           keywords.SQLDialect
		sql, construct string
	}{
		{dBigQuery, "SELECT values FROM t", "bare column name VALUES"},
		{dClickHouse, "SELECT interval FROM t", "bare column name INTERVAL"},
		{dClickHouse, "SELECT * APPLY quantile(0.9) FROM t", "APPLY"},
		{dClickHouse, "ALTER TABLE mv MODIFY QUERY SELECT a, b FROM t SETTINGS max_threads = 2, max_block_size = 100", "ClickHouse ALTER TABLE MODIFY"},
	} {
		wantRefusal(t, tc.sql, tc.from, dPostgres, tc.construct)
	}
}
