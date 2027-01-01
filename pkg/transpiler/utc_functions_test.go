// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCurrentUTC(t *testing.T) {
	const snowflake = "CAST(CONVERT_TIMEZONE('UTC', CURRENT_TIMESTAMP) AS TIMESTAMP_NTZ)"
	clocks := map[keywords.SQLDialect]string{
		dPostgres: "CURRENT_TIMESTAMP AT TIME ZONE 'UTC'", dSQLite: "CURRENT_TIMESTAMP", dSQLServer: "SYSUTCDATETIME()",
		dClickHouse: "now64(6, 'UTC')", dSnowflake: snowflake, dBigQuery: "CURRENT_DATETIME()", dRedshift: "SYSDATE",
	}
	for to, want := range clocks {
		for _, sql := range []string{"UTC_TIMESTAMP", "UTC_TIMESTAMP()", "utc_timestamp(6)"} {
			wantTranspiled(t, "SELECT "+sql, dMySQL, to, "SELECT "+want)
		}
		wantTranspiled(t, "SELECT SYS_EXTRACT_UTC(SYSTIMESTAMP) FROM t", dOracle, to, "SELECT "+want+" FROM t")
	}
	wantTranspiled(t, "SELECT SYS_EXTRACT_UTC(SYSTIMESTAMP) FROM t", dOracle, dMySQL, "SELECT UTC_TIMESTAMP(6) FROM t")
	for _, tc := range []struct {
		sql  string
		to   keywords.SQLDialect
		want string
	}{
		{"UTC_TIMESTAMP()", dOracle, "SYS_EXTRACT_UTC(SYSTIMESTAMP)"},
		{"UTC_DATE()", dOracle, "TRUNC(SYS_EXTRACT_UTC(SYSTIMESTAMP))"},
		{"UTC_DATE", dPostgres, "CAST(CURRENT_TIMESTAMP AT TIME ZONE 'UTC' AS DATE)"},
		{"UTC_DATE", dSQLite, "CURRENT_DATE"},
		{"UTC_DATE()", dBigQuery, "CURRENT_DATE()"},
		{"UTC_TIME()", dSQLServer, "CAST(SYSUTCDATETIME() AS TIME)"},
		{"UTC_TIMESTAMP()", dMariaDB, "UTC_TIMESTAMP()"},
		{"NOW(3)", dPostgres, "CURRENT_TIMESTAMP(3)"},
		{"CURRENT_TIMESTAMP(3)", dClickHouse, "now64(3)"},
		{"NOW(3)", dSQLServer, "CAST(SYSDATETIME() AS DATETIME2(3))"},
		{"NOW( 3)", dClickHouse, "now64(3)"},
		{"NOW(3)", dMariaDB, "NOW(3)"},
		{"lamp(1)", dClickHouse, "lamp(1)"},
	} {
		wantTranspiled(t, "SELECT "+tc.sql+" FROM t", dMySQL, tc.to, "SELECT "+tc.want+" FROM t")
	}
	// A quoted name is a column.
	wantTranspiled(t, "SELECT `utc_date` FROM t", dMySQL, dPostgres, `SELECT "utc_date" FROM t`)
	wantTranspiled(t, `SELECT "SESSIONTIMEZONE" FROM t`, dOracle, dPostgres, `SELECT SESSIONTIMEZONE FROM t`)
	wantTranspiled(t, "CREATE TABLE t (a DATETIME DEFAULT (UTC_TIMESTAMP()))", dMySQL, dPostgres,
		"CREATE TABLE t (a TIMESTAMP(0) DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'))")
}

func TestTimeZoneRefusals(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, name string
	}{
		{dMySQL, dOracle, "UTC_TIME()", "UTC_TIME()"},
		{dMySQL, dClickHouse, "UTC_TIME", "UTC_TIME"},
		{dMySQL, dPostgres, "CONVERT_TZ(d, 'UTC', 'Asia/Kolkata')", "CONVERT_TZ()"},
		{dMySQL, dSQLite, "NOW(3)", "NOW()"},
		{dMySQL, dSQLite, "LOCALTIME", "LOCALTIME"},
		{dPostgres, dSQLite, "LOCALTIMESTAMP", "LOCALTIMESTAMP"},
		{dOracle, dPostgres, "SYS_EXTRACT_UTC(d)", "SYS_EXTRACT_UTC()"},
		{dOracle, dMySQL, "FROM_TZ(d, 'UTC')", "FROM_TZ()"},
		{dOracle, dSnowflake, "SESSIONTIMEZONE", "SESSIONTIMEZONE"},
		{dOracle, dPostgres, "NEW_TIME(d, 'EST', 'PST')", "NEW_TIME()"},
		{dOracle, dPostgres, "TZ_OFFSET('UTC')", "TZ_OFFSET()"},
	} {
		wantRefusal(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, tc.name)
	}
}
