// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import "testing"

// String aggregates spell their ordering differently (#1050): PostgreSQL,
// BigQuery and SQLite 3.44+ inside the arguments (STRING_AGG(x, s ORDER BY
// k)), SQL Server in WITHIN GROUP, MySQL and MariaDB before SEPARATOR. Where
// transpile already carries the function to the target, the ordering moves
// with it; where the target cannot order it (ClickHouse), the ordered form is
// refused. The ordered outputs were run on PostgreSQL 17, SQL Server (Azure
// SQL Edge), MySQL 8.4, MariaDB 11.8, SQLite 3.54 and ClickHouse 26.11 over
// rows with NULL keys and NULL values, and returned the source's string.
func TestTranspileStringAggOrdering(t *testing.T) {
	runGapCases(t, []gapCase{
		// To SQL Server the ORDER BY moves to WITHIN GROUP, NULL key included.
		{name: "pg ordered to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT STRING_AGG(name, ',' ORDER BY id) FROM t",
			want: "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY CASE WHEN id IS NULL THEN 1 ELSE 0 END, id) FROM t"},
		{name: "pg ordered DESC to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT g, STRING_AGG(name, '-' ORDER BY id DESC, name) FROM t GROUP BY g",
			want: "SELECT g, STRING_AGG(name, '-') WITHIN GROUP (ORDER BY CASE WHEN id IS NULL THEN 0 ELSE 1 END, id DESC, CASE WHEN name IS NULL THEN 1 ELSE 0 END, name) FROM t GROUP BY g"},
		{name: "pg explicit NULLS FIRST to sqlserver", from: dPostgres, to: dSQLServer,
			sql:  "SELECT STRING_AGG(name, ',' ORDER BY id NULLS FIRST) FROM t",
			want: "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY id) FROM t"},
		{name: "pg unordered to sqlserver unchanged", from: dPostgres, to: dSQLServer,
			sql: "SELECT STRING_AGG(name, ',') FROM t", want: "SELECT STRING_AGG(name, ',') FROM t"},
		{name: "bigquery ordered to sqlserver", from: dBigQuery, to: dSQLServer,
			sql:  "SELECT STRING_AGG(name, ',' ORDER BY id) FROM t",
			want: "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY id) FROM t"},
		// SQL Server's STRING_AGG has no DISTINCT form.
		{name: "pg DISTINCT to sqlserver refused", from: dPostgres, to: dSQLServer,
			sql: "SELECT STRING_AGG(DISTINCT name, ',') FROM t", refusal: "DISTINCT"},

		// From SQL Server the WITHIN GROUP moves into the arguments.
		{name: "sqlserver ordered to pg", from: dSQLServer, to: dPostgres,
			sql:  "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY id) FROM t",
			want: "SELECT STRING_AGG(name, ',' ORDER BY id NULLS FIRST) FROM t"},
		{name: "sqlserver CASE key to pg", from: dSQLServer, to: dPostgres,
			sql:  "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY CASE WHEN id IS NULL THEN 1 ELSE 0 END, id) FROM t",
			want: "SELECT STRING_AGG(name, ',' ORDER BY CASE WHEN id IS NULL THEN 1 ELSE 0 END NULLS FIRST, id NULLS FIRST) FROM t"},
		{name: "sqlserver ordered to bigquery", from: dSQLServer, to: dBigQuery,
			sql:  "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY id DESC) FROM t",
			want: "SELECT STRING_AGG(name, ',' ORDER BY id DESC) FROM t"},
		{name: "sqlserver ordered to sqlite", from: dSQLServer, to: dSQLite,
			sql:  "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY id) FROM t",
			want: "SELECT STRING_AGG(name, ',' ORDER BY id) FROM t"},
		{name: "sqlserver ordered to clickhouse refused", from: dSQLServer, to: dClickHouse,
			sql: "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY id) FROM t", refusal: "WITHIN GROUP"},

		// ClickHouse has no ordering inside an aggregate call.
		{name: "pg unordered to clickhouse unchanged", from: dPostgres, to: dClickHouse,
			sql: "SELECT STRING_AGG(name, ',') FROM t", want: "SELECT STRING_AGG(name, ',') FROM t"},
		{name: "pg ordered to clickhouse refused", from: dPostgres, to: dClickHouse,
			sql: "SELECT STRING_AGG(name, ',' ORDER BY id) FROM t", refusal: "ORDER BY inside STRING_AGG()"},
		{name: "bigquery ordered to clickhouse refused", from: dBigQuery, to: dClickHouse,
			sql: "SELECT STRING_AGG(name, ',' ORDER BY id) FROM t", refusal: "ORDER BY inside STRING_AGG()"},
		{name: "sqlite ordered to clickhouse refused", from: dSQLite, to: dClickHouse,
			sql: "SELECT group_concat(name, ',' ORDER BY id) FROM t", refusal: "ORDER BY inside GROUP_CONCAT()"},
		{name: "sqlite unordered to clickhouse unchanged", from: dSQLite, to: dClickHouse,
			sql: "SELECT group_concat(name, ',') FROM t", want: "SELECT group_concat(name, ',') FROM t"},

		// MySQL and MariaDB write the separator after SEPARATOR; SQLite as
		// the second argument. GROUP_CONCAT(name, ',') on MySQL concatenates
		// name and ',' per row ("c,,b,,a,,d,"), so the form is translated
		// both ways.
		{name: "mysql ordered to sqlite", from: dMySQL, to: dSQLite,
			sql:  "SELECT GROUP_CONCAT(name ORDER BY id SEPARATOR '-') FROM t",
			want: "SELECT GROUP_CONCAT(name, '-' ORDER BY id) FROM t"},
		{name: "mysql DESC to sqlite", from: dMySQL, to: dSQLite,
			sql:  "SELECT GROUP_CONCAT(name ORDER BY id DESC) FROM t",
			want: "SELECT GROUP_CONCAT(name ORDER BY id DESC) FROM t"},
		{name: "mariadb separator to sqlite", from: dMariaDB, to: dSQLite,
			sql:  "SELECT GROUP_CONCAT(name SEPARATOR '') FROM t",
			want: "SELECT GROUP_CONCAT(name, '') FROM t"},
		{name: "mysql DISTINCT with the default separator to sqlite", from: dMySQL, to: dSQLite,
			sql:  "SELECT GROUP_CONCAT(DISTINCT name ORDER BY name SEPARATOR ','), GROUP_CONCAT(DISTINCT id) FROM t",
			want: "SELECT GROUP_CONCAT(DISTINCT name ORDER BY name), GROUP_CONCAT(DISTINCT id) FROM t"},
		{name: "mysql DISTINCT with another separator to sqlite refused", from: dMySQL, to: dSQLite,
			sql: "SELECT GROUP_CONCAT(DISTINCT name SEPARATOR '-') FROM t", refusal: "DISTINCT"},
		{name: "mysql several expressions to sqlite refused", from: dMySQL, to: dSQLite,
			sql: "SELECT GROUP_CONCAT(a, b) FROM t", refusal: "GROUP_CONCAT() of several expressions"},
		{name: "sqlite separator to mysql", from: dSQLite, to: dMySQL,
			sql:  "SELECT group_concat(name, '-' ORDER BY id) FROM t",
			want: "SELECT group_concat(name ORDER BY id SEPARATOR '-') FROM t"},
		{name: "sqlite separator to mariadb", from: dSQLite, to: dMariaDB,
			sql:  "SELECT group_concat(name, ';') FROM t",
			want: "SELECT group_concat(name SEPARATOR ';') FROM t"},
		{name: "sqlite one argument to mysql unchanged", from: dSQLite, to: dMySQL,
			sql: "SELECT group_concat(name ORDER BY id) FROM t", want: "SELECT group_concat(name ORDER BY id) FROM t"},
		{name: "sqlite column separator to mysql refused", from: dSQLite, to: dMySQL,
			sql: "SELECT group_concat(name, sep) FROM t", refusal: "separator"},
		{name: "mysql to mariadb unchanged", from: dMySQL, to: dMariaDB,
			sql:  "SELECT GROUP_CONCAT(name ORDER BY id SEPARATOR '-') FROM t",
			want: "SELECT GROUP_CONCAT(name ORDER BY id SEPARATOR '-') FROM t"},
		{name: "oracle LISTAGG to snowflake unchanged", from: dOracle, to: dSnowflake,
			sql:  "SELECT LISTAGG(name, ',') WITHIN GROUP (ORDER BY id) FROM t",
			want: "SELECT LISTAGG(name, ',') WITHIN GROUP (ORDER BY id) FROM t"},
	})
}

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
