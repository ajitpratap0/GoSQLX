// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestTiedRows(t *testing.T) {
	const ties = "SELECT TOP (3) WITH TIES a, b FROM t ORDER BY b DESC"
	const percent = "SELECT TOP 10 PERCENT a, b AS c FROM t ORDER BY c"
	const share = " AS qualify_1, COUNT(*) OVER () AS qualify_2 FROM t) qualified WHERE (qualify_1 - 1) * 100 < 10 * qualify_2 ORDER BY c"
	for _, tc := range []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{ties, dSQLServer, dPostgres, "SELECT a, b FROM t ORDER BY b DESC NULLS LAST FETCH FIRST 3 ROWS WITH TIES"},
		{ties, dSQLServer, dMariaDB, "SELECT a, b FROM t ORDER BY b DESC FETCH FIRST 3 ROWS WITH TIES"},
		{ties, dSQLServer, dOracle, "SELECT a, b FROM t ORDER BY b DESC NULLS LAST FETCH FIRST 3 ROWS WITH TIES"},
		{ties, dSQLServer, dClickHouse, "SELECT a, b FROM t ORDER BY b DESC LIMIT 3 WITH TIES"},
		{ties, dSQLServer, dMySQL, "SELECT a, b FROM (SELECT a, b, RANK() OVER (ORDER BY b DESC) AS qualify_1 FROM t) qualified WHERE qualify_1 <= 3 ORDER BY b DESC"},
		{ties, dSQLServer, dSnowflake, "SELECT a, b FROM t QUALIFY RANK() OVER (ORDER BY b DESC NULLS LAST) <= 3 ORDER BY b DESC NULLS LAST"},
		{percent, dSQLServer, dSQLite, "SELECT a, c FROM (SELECT a, b AS c, ROW_NUMBER() OVER (ORDER BY b)" + share},
		{percent, dSQLServer, dOracle, "SELECT a, b AS c FROM t ORDER BY c NULLS FIRST FETCH FIRST 10 PERCENT ROWS ONLY"},
		{"SELECT a FROM t ORDER BY b FETCH FIRST 5 PERCENT ROWS WITH TIES", dOracle, dSnowflake, "SELECT a FROM t QUALIFY (RANK() OVER (ORDER BY b) - 1) * 100 < 5 * COUNT(*) OVER () ORDER BY b"},
		{"SELECT a FROM t ORDER BY b FETCH FIRST 5 PERCENT ROWS WITH TIES", dOracle, dSQLServer, "SELECT TOP (5) PERCENT WITH TIES a FROM t ORDER BY CASE WHEN b IS NULL THEN 1 ELSE 0 END, b"},
		{"SELECT a FROM t ORDER BY a LIMIT 2 WITH TIES", dClickHouse, dSQLServer, "SELECT TOP (2) WITH TIES a FROM t ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a"},
		{"SELECT a FROM t WHERE a IN (SELECT TOP 1 WITH TIES a FROM u ORDER BY b)", dSQLServer, dMySQL, "SELECT a FROM t WHERE a IN (SELECT a FROM (SELECT a, RANK() OVER (ORDER BY b) AS qualify_1, b AS qualify_2 FROM u) qualified WHERE qualify_1 <= 1 ORDER BY qualify_2)"},
	} {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.want)
	}
	for _, sql := range []string{
		"SELECT TOP 3 WITH TIES * FROM t ORDER BY b",          // the filter needs the column names
		"SELECT DISTINCT TOP 3 WITH TIES a FROM t ORDER BY a", // ranks count before DISTINCT
		"SELECT TOP 10 PERCENT a FROM t",
		"SELECT TOP 3 WITH TIES a FROM t ORDER BY 1",
		"SELECT TOP 3 WITH TIES a FROM t UNION ALL SELECT a FROM u ORDER BY a",
	} {
		if got, err := Transpile(sql, dSQLServer, dMySQL); err == nil {
			t.Errorf("%s: got %q, want a refusal", sql, got)
		}
	}
}

// Only Oracle and SQL Server have a national character set.
func TestNationalStrings(t *testing.T) {
	const sql = "SELECT a FROM t WHERE b = N'x '"
	for _, to := range []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLite, dSnowflake, dBigQuery, dRedshift, dClickHouse} {
		wantTranspiled(t, sql, dSQLServer, to, "SELECT a FROM t WHERE b = 'x '")
	}
	wantTranspiled(t, sql, dSQLServer, dOracle, sql)
	wantTranspiled(t, sql, dSQLServer, dSQLServer, sql)
	wantTranspiled(t, sql, dPostgres, dPostgres, sql)
	wantTranspiled(t, sql, dMySQL, dMariaDB, sql)
	wantTranspiled(t, "SELECT nq'[it's]' FROM dual", dOracle, dPostgres, "SELECT 'it''s'")
}
