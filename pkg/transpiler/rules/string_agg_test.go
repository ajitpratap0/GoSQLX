// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package rules_test

import "testing"

// The ordering moves with the aggregate, including the sort keys added
// for NULL placement. ClickHouse cannot express the ordered form.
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
			want: "SELECT STRING_AGG(CAST(name AS TEXT), ',' ORDER BY id NULLS FIRST) FROM t"},
		{name: "sqlserver CASE key to pg", from: dSQLServer, to: dPostgres,
			sql:  "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY CASE WHEN id IS NULL THEN 1 ELSE 0 END, id) FROM t",
			want: "SELECT STRING_AGG(CAST(name AS TEXT), ',' ORDER BY CASE WHEN id IS NULL THEN 1 ELSE 0 END NULLS FIRST, id NULLS FIRST) FROM t"},
		{name: "sqlserver ordered to bigquery", from: dSQLServer, to: dBigQuery,
			sql:  "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY id DESC) FROM t",
			want: "SELECT STRING_AGG(name, ',' ORDER BY id DESC) FROM t"},
		{name: "sqlserver ordered to sqlite", from: dSQLServer, to: dSQLite,
			sql:  "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY id) FROM t",
			want: "SELECT GROUP_CONCAT(name, ',' ORDER BY id) FROM t"},
		{name: "sqlserver ordered to clickhouse refused", from: dSQLServer, to: dClickHouse,
			sql: "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY id) FROM t", refusal: "WITHIN GROUP"},

		// ClickHouse has no ordering inside an aggregate call.
		{name: "pg unordered to clickhouse", from: dPostgres, to: dClickHouse,
			sql: "SELECT STRING_AGG(name, ',') FROM t", want: "SELECT CASE WHEN COUNT(name) = 0 THEN NULL ELSE arrayStringConcat(groupArray(name), ',') END FROM t"},
		{name: "pg ordered to clickhouse refused", from: dPostgres, to: dClickHouse,
			sql: "SELECT STRING_AGG(name, ',' ORDER BY id) FROM t", refusal: "ORDER BY inside STRING_AGG()"},
		{name: "bigquery ordered to clickhouse refused", from: dBigQuery, to: dClickHouse,
			sql: "SELECT STRING_AGG(name, ',' ORDER BY id) FROM t", refusal: "ORDER BY inside STRING_AGG()"},
		{name: "sqlite ordered to clickhouse refused", from: dSQLite, to: dClickHouse,
			sql: "SELECT group_concat(name, ',' ORDER BY id) FROM t", refusal: "ORDER BY inside GROUP_CONCAT()"},
		{name: "sqlite unordered to clickhouse", from: dSQLite, to: dClickHouse,
			sql: "SELECT group_concat(name, ',') FROM t", want: "SELECT CASE WHEN COUNT(name) = 0 THEN NULL ELSE arrayStringConcat(groupArray(name), ',') END FROM t"},

		// MySQL and MariaDB write the separator after SEPARATOR; SQLite as
		// the second argument. GROUP_CONCAT(name, ',') on MySQL concatenates
		// name and ',' per row ("c,,b,,a,,d,"), so the form is translated
		// both ways.
		{name: "mysql ordered to sqlite", from: dMySQL, to: dSQLite,
			sql:  "SELECT GROUP_CONCAT(name ORDER BY id SEPARATOR '-') FROM t",
			want: "SELECT GROUP_CONCAT(name, '-' ORDER BY id) FROM t"},
		{name: "mysql DESC to sqlite", from: dMySQL, to: dSQLite,
			sql:  "SELECT GROUP_CONCAT(name ORDER BY id DESC) FROM t",
			want: "SELECT GROUP_CONCAT(name, ',' ORDER BY id DESC) FROM t"},
		{name: "mariadb separator to sqlite", from: dMariaDB, to: dSQLite,
			sql:  "SELECT GROUP_CONCAT(name SEPARATOR '') FROM t",
			want: "SELECT GROUP_CONCAT(name, '') FROM t"},
		{name: "mysql DISTINCT with the default separator to sqlite", from: dMySQL, to: dSQLite,
			sql:  "SELECT GROUP_CONCAT(DISTINCT name ORDER BY name SEPARATOR ','), GROUP_CONCAT(DISTINCT id) FROM t",
			want: "SELECT GROUP_CONCAT(DISTINCT name ORDER BY name), GROUP_CONCAT(DISTINCT id) FROM t"},
		{name: "mysql DISTINCT with another separator to sqlite refused", from: dMySQL, to: dSQLite,
			sql: "SELECT GROUP_CONCAT(DISTINCT name SEPARATOR '-') FROM t", refusal: "DISTINCT"},
		{name: "mysql several expressions to sqlite", from: dMySQL, to: dSQLite,
			sql: "SELECT GROUP_CONCAT(a, b) FROM t", want: "SELECT GROUP_CONCAT((CAST(a AS TEXT) || b), ',') FROM t"},
		{name: "sqlite separator to mysql", from: dSQLite, to: dMySQL,
			sql:  "SELECT group_concat(name, '-' ORDER BY id) FROM t",
			want: "SELECT GROUP_CONCAT(name ORDER BY id SEPARATOR '-') FROM t"},
		{name: "sqlite separator to mariadb", from: dSQLite, to: dMariaDB,
			sql:  "SELECT group_concat(name, ';') FROM t",
			want: "SELECT GROUP_CONCAT(name SEPARATOR ';') FROM t"},
		{name: "sqlite one argument to mysql", from: dSQLite, to: dMySQL,
			sql: "SELECT group_concat(name ORDER BY id) FROM t", want: "SELECT GROUP_CONCAT(name ORDER BY id SEPARATOR ',') FROM t"},
		{name: "sqlite column separator to mysql refused", from: dSQLite, to: dMySQL,
			sql: "SELECT group_concat(name, sep) FROM t", refusal: "separator"},
		{name: "mysql to mariadb unchanged", from: dMySQL, to: dMariaDB,
			sql:  "SELECT GROUP_CONCAT(name ORDER BY id SEPARATOR '-') FROM t",
			want: "SELECT GROUP_CONCAT(name ORDER BY id SEPARATOR '-') FROM t"},
		{name: "oracle LISTAGG to snowflake", from: dOracle, to: dSnowflake,
			sql:  "SELECT LISTAGG(name, ',') WITHIN GROUP (ORDER BY id) FROM t",
			want: "SELECT NULLIF(LISTAGG(name, ',') WITHIN GROUP (ORDER BY id), '') FROM t"},
	})
}
