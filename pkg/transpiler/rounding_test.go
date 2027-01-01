// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestIntegerCastFraction(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dSQLite, dPostgres, "SELECT CAST(a * 1.5 AS INTEGER), CAST(a AS INTEGER) FROM t", "SELECT CAST(TRUNC(a * 1.5) AS INTEGER), CAST(a AS INTEGER) FROM t"},
		{dSQLServer, dOracle, "SELECT CAST(-3.7 AS INT) FROM t", "SELECT CAST(TRUNC(-3.7) AS INT) FROM t"},
		{dClickHouse, dSnowflake, "SELECT CAST(CAST(a AS Float64) AS Int32) FROM t", "SELECT CAST(TRUNC(CAST(a AS DOUBLE)) AS INT) FROM t"},
		{dPostgres, dSQLite, "SELECT CAST(a / 2.0 AS INTEGER) FROM t", "SELECT CAST(ROUND(a / 2.0, 0) AS INTEGER) FROM t"},
		{dPostgres, dClickHouse, "SELECT CAST(-2.5 AS INTEGER) FROM t", "SELECT CAST(ROUND(toDecimal128(-2.5, 10), 0) AS INTEGER) FROM t"},
		{dPostgres, dSQLServer, "SELECT CAST(ROUND(a * 1.5) AS INTEGER) FROM t", "SELECT CAST(ROUND(a * 1.5, 0) AS INTEGER) FROM t"},
		{dSQLServer, dPostgres, "SELECT CAST(a AS INT), CAST(FLOOR(a * 1.5) AS INT), CAST(CEILING(a * 1.5) AS INT) FROM t", "SELECT CAST(a AS INT), CAST(FLOOR(a * 1.5) AS INT), CAST(CEILING(a * 1.5) AS INT) FROM t"},
		{dPostgres, dOracle, "SELECT CAST(a * 1.5 AS INTEGER) FROM t", "SELECT CAST(a * 1.5 AS INTEGER) FROM t"},
		{dSQLite, dPostgres, "SELECT CAST(julianday(a) - julianday(b) AS INTEGER) FROM t", "SELECT CAST(TRUNC((EXTRACT(EPOCH FROM CAST(a AS TIMESTAMP) - CAST(b AS TIMESTAMP)) / 86400.0)) AS INTEGER) FROM t"},
	} {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.want)
	}
}

// MySQL sorts GROUP_CONCAT by the direction of a constant key instead of the
// direction of the key after it.
func TestTextAggregateNullKey(t *testing.T) {
	wantTranspiled(t, "SELECT STRING_AGG(n, ',' ORDER BY id DESC, g) FROM t", dPostgres, dMySQL,
		"SELECT GROUP_CONCAT(n ORDER BY CASE WHEN id IS NULL THEN 1 ELSE 0 END DESC, id DESC, CASE WHEN g IS NULL THEN 1 ELSE 0 END, g SEPARATOR ',') FROM t")
	wantTranspiled(t, "SELECT n FROM t ORDER BY id DESC", dPostgres, dMySQL,
		"SELECT n FROM t ORDER BY CASE WHEN id IS NULL THEN 0 ELSE 1 END, id DESC")
}

func TestCastToChar(t *testing.T) {
	for _, tc := range []struct {
		to   keywords.SQLDialect
		want string
	}{{dPostgres, "TEXT"}, {dSQLServer, "NVARCHAR(MAX)"}, {dOracle, "VARCHAR2(4000)"}, {dSQLite, "CHAR"}, {dMariaDB, "CHAR"}} {
		wantTranspiled(t, "SELECT CAST(a AS CHAR) FROM t", dMySQL, tc.to, "SELECT CAST(a AS "+tc.want+") FROM t")
	}
	wantTranspiled(t, "SELECT CAST(a AS CHAR(5)) FROM t", dMySQL, dPostgres, "SELECT CAST(a AS CHAR(5)) FROM t")
}
