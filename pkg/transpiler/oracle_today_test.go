// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import "testing"

// Oracle CURRENT_DATE is the date and time in the session time zone, and
// TRUNC(CURRENT_DATE) that date at midnight (#1050). PostgreSQL, Snowflake,
// Redshift and BigQuery CURRENT_DATE, MySQL and MariaDB CURDATE() and
// ClickHouse CURRENT_DATE also follow the session time zone (checked with the
// session at UTC-8 while UTC was a day later on Oracle 23ai, PostgreSQL 17,
// MySQL 8.4, MariaDB 11.8 and ClickHouse 26.11). SQL Server has no session
// time zone (GETDATE() is the server's local time) and SQLite's 'now' is UTC,
// so those are refused, for TRUNC(CURRENT_DATE) and for CURRENT_DATE itself.
func TestTranspileOracleTruncCurrentDate(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "pg", from: dOracle, to: dPostgres,
			sql: "SELECT TRUNC(CURRENT_DATE) FROM dual", want: "SELECT CURRENT_DATE"},
		{name: "pg day format", from: dOracle, to: dPostgres,
			sql: "SELECT TRUNC(CURRENT_DATE, 'DD'), TRUNC(CURRENT_DATE, 'ddd'), TRUNC(current_date, 'J') FROM dual", want: "SELECT CURRENT_DATE, CURRENT_DATE, CURRENT_DATE"},
		{name: "mysql", from: dOracle, to: dMySQL,
			sql: "SELECT * FROM t WHERE d >= TRUNC(CURRENT_DATE)", want: "SELECT * FROM t WHERE d >= CURDATE()"},
		{name: "mariadb", from: dOracle, to: dMariaDB,
			sql: "SELECT TRUNC(CURRENT_DATE, 'DD') FROM dual", want: "SELECT CURDATE() FROM dual"},
		{name: "snowflake", from: dOracle, to: dSnowflake,
			sql: "SELECT TRUNC(CURRENT_DATE) FROM t", want: "SELECT CURRENT_DATE FROM t"},
		{name: "clickhouse", from: dOracle, to: dClickHouse,
			sql: "SELECT TRUNC(CURRENT_DATE) FROM t", want: "SELECT CURRENT_DATE FROM t"},
		{name: "redshift", from: dOracle, to: dRedshift,
			sql: "SELECT TRUNC(CURRENT_DATE) FROM t", want: "SELECT CURRENT_DATE FROM t"},
		{name: "bigquery", from: dOracle, to: dBigQuery,
			sql: "SELECT TRUNC(CURRENT_DATE, 'DD') FROM t", want: "SELECT CURRENT_DATE FROM t"},
		{name: "generic unchanged", from: dOracle, to: dGeneric,
			sql: "SELECT TRUNC(CURRENT_DATE) FROM t", want: "SELECT TRUNC(CURRENT_DATE) FROM t"},
		{name: "sqlserver refused", from: dOracle, to: dSQLServer,
			sql: "SELECT TRUNC(CURRENT_DATE) FROM dual", refusal: "session time zone"},
		{name: "sqlite refused", from: dOracle, to: dSQLite,
			sql: "SELECT TRUNC(CURRENT_DATE, 'DD') FROM dual", refusal: "session time zone"},
		{name: "CURRENT_DATE to sqlserver refused", from: dOracle, to: dSQLServer,
			sql: "SELECT CURRENT_DATE FROM dual", refusal: "session time zone"},
		{name: "CURRENT_DATE to sqlite refused", from: dOracle, to: dSQLite,
			sql: "SELECT CURRENT_DATE FROM dual", refusal: "session time zone"},
		{name: "CURRENT_DATE to mysql", from: dOracle, to: dMySQL,
			sql: "SELECT CURRENT_DATE FROM dual", want: "SELECT CURRENT_TIMESTAMP FROM dual"},
		// Other units, ROUND and arithmetic keep their refusals.
		{name: "month unit refused", from: dOracle, to: dPostgres,
			sql: "SELECT TRUNC(CURRENT_DATE, 'MM') FROM dual", refusal: "Oracle CURRENT_DATE in TRUNC"},
		{name: "ROUND refused", from: dOracle, to: dPostgres,
			sql: "SELECT ROUND(CURRENT_DATE) FROM dual", refusal: "Oracle CURRENT_DATE in ROUND"},
		{name: "arithmetic refused", from: dOracle, to: dMySQL,
			sql: "SELECT TRUNC(CURRENT_DATE) - 1 FROM dual", refusal: "date arithmetic"},
		// SYSDATE is the database server's operating-system time.
		{name: "TRUNC(SYSDATE) refused", from: dOracle, to: dPostgres,
			sql: "SELECT TRUNC(SYSDATE) FROM dual", refusal: "operating-system time zone"},
		{name: "TRUNC(SYSDATE) to sqlserver refused", from: dOracle, to: dSQLServer,
			sql: "SELECT TRUNC(SYSDATE) FROM dual", refusal: "operating-system time zone"},
	})
}
