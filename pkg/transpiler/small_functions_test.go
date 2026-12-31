// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestSmallCalls(t *testing.T) {
	for _, tc := range []dateCase{
		{dOracle, dPostgres, "NVL2('',1,2), DECODE('',NULL,1,2)", "CASE WHEN NULL IS NOT NULL THEN 1 ELSE 2 END, CASE WHEN NULL IS NULL THEN 1 ELSE 2 END"},
		{dSQLServer, dOracle, "CHARINDEX('x',s,n)", "INSTR(s, 'x', CASE WHEN n < 1 THEN 1 ELSE n END)"},
		{dSnowflake, dPostgres, "DIV0(1,2)", "CASE WHEN 2 = 0 THEN 0 ELSE 1 * 1.0 / 2 END"},
		{dOracle, dPostgres, "NVL2(a,b,c)", "CASE WHEN a IS NOT NULL THEN b ELSE c END"},
		{dSnowflake, dSQLServer, "NVL2(a,b,c)", "CASE WHEN a IS NOT NULL THEN b ELSE c END"},
		{dOracle, dMySQL, "DECODE(x, 1, a, NULL, b, c)", "CASE WHEN x = 1 THEN a WHEN x IS NULL THEN b ELSE c END"},
		{dOracle, dPostgres, "DECODE(x, '', 0, k, 1)", "CASE WHEN x IS NULL THEN 0 WHEN (x = k OR (x IS NULL AND k IS NULL)) THEN 1 END"},
		{dSnowflake, dPostgres, "DECODE(x, k, a, b)", "CASE WHEN (x = k OR (x IS NULL AND k IS NULL)) THEN a ELSE b END"},
		{dClickHouse, dPostgres, "sumIf(1,c), countIf(c)", "COALESCE(SUM(CASE WHEN c THEN 1 END), 0), COUNT(CASE WHEN c THEN 1 END)"},
		{dClickHouse, dSQLServer, "sumIf(1,c)", "COALESCE(SUM(CASE WHEN c <> 0 THEN 1 END), 0)"},
		{dClickHouse, dBigQuery, "countIf(x > 0)", "COUNT(CASE WHEN x > 0 THEN 1 END)"},
		{dSnowflake, dPostgres, "DIV0(a, b + 1)", "CASE WHEN (b + 1) = 0 THEN 0 ELSE a * 1.0 / (b + 1) END"},
		{dSnowflake, dOracle, "DIV0(x, NULL)", "CASE WHEN NULL = 0 THEN 0 ELSE x / NULL END"},
		{dSQLServer, dPostgres, "CHARINDEX('x', s, 3)", "CASE WHEN POSITION('x' IN SUBSTR(s, 3)) = 0 THEN 0 ELSE POSITION('x' IN SUBSTR(s, 3)) + 2 END"},
		{dSQLServer, dSQLite, "CHARINDEX('x', s, 0)", "INSTR(s, 'x')"},
		{dSQLServer, dOracle, "CHARINDEX('x', s, 3)", "INSTR(s, 'x', 3)"},
		{dSQLServer, dMySQL, "CHARINDEX('x', s, 2)", "LOCATE('x', s, 2)"},
		{dSQLServer, dSnowflake, "CHARINDEX('x', s)", "POSITION('x', s)"},
		{dSQLServer, dClickHouse, "CHARINDEX('x', s)", "positionUTF8(s, 'x')"},
		{dSQLServer, dBigQuery, "CHARINDEX('x', s)", "INSTR(s, 'x')"},
		{dSQLServer, dPostgres, "DB_NAME()", "CURRENT_DATABASE()"},
		{dSQLServer, dMySQL, "DB_NAME()", "DATABASE()"},
		{dSQLServer, dClickHouse, "DB_NAME()", "currentDatabase()"},
		{dMySQL, dMariaDB, "DATABASE(), SCHEMA()", "DATABASE(), SCHEMA()"},
		{dSQLServer, dPostgres, "[NEWID](), [CONVERT](INT, x)", "\"NEWID\"(), \"CONVERT\"(INT, x)"},
		{dPostgres, dMySQL, "NVL2(a,b,c), DIV0(a,b), sumIf(a,b), NEWID(), DECODE(x, 'hex')", "NVL2(a, b, c), DIV0(a, b), sumIf(a, b), NEWID(), DECODE(x, 'hex')"},
	} {
		wantTranspiled(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, "SELECT "+tc.want+" FROM t")
	}
}

func TestServerConversions(t *testing.T) {
	for _, tc := range []struct {
		to        keywords.SQLDialect
		sql, want string
	}{
		{dPostgres, "CONVERT(INT, x), CONVERT(DECIMAL(8,2), y)", "CAST(x AS INT), CAST(y AS DECIMAL(8, 2))"},
		{dMySQL, "CONVERT(INT,x)", "CAST(TRUNCATE(x, 0) AS SIGNED)"},
		{dPostgres, "CONVERT(DATETIME,x)", "CAST(x AS TIMESTAMP)"},
		{dSnowflake, "TRY_CONVERT(INT,'42'), TRY_CAST('1' AS INT)", "TRY_CAST('42' AS INT), TRY_CAST('1' AS INT)"},
		{dBigQuery, "TRY_CONVERT(INT,x), TRY_CAST(s AS INT)", "SAFE_CAST(x AS INT), SAFE_CAST(s AS INT)"},
		{dPostgres, "CONVERT(VARCHAR(10),x,23)", "TO_CHAR(x, 'YYYY-MM-DD')"},
		{dOracle, "CONVERT(CHAR(8),x,112)", "TO_CHAR(x, 'YYYYMMDD')"},
		{dMariaDB, "CONVERT(VARCHAR(19),x,120)", "DATE_FORMAT(x, '%Y-%m-%d %H:%i:%s')"},
		{dMySQL, "CONVERT(VARCHAR(23),x,121)", "LEFT(DATE_FORMAT(x, '%Y-%m-%d %H:%i:%s.%f'), 23)"},
		{dPostgres, "CONVERT(VARCHAR(23),x,121)", "TO_CHAR(x, 'YYYY-MM-DD HH24:MI:SS.MS')"},
		{dRedshift, "CONVERT(VARCHAR(23),x,121)", "TO_CHAR(x, 'YYYY-MM-DD HH24:MI:SS.MS')"},
		{dSnowflake, "CONVERT(VARCHAR(23),x,121)", "TO_CHAR(x, 'YYYY-MM-DD HH24:MI:SS.FF3')"},
		{dSQLite, "CONVERT(VARCHAR(23),x,121)", "strftime('%Y-%m-%d %H:%M:%f', x)"},
		{dClickHouse, "CONVERT(VARCHAR(23),x,121)", "leftUTF8(formatDateTime(x, '%Y-%m-%d %H:%i:%S.%f'), 23)"},
		{dBigQuery, "CONVERT(VARCHAR(23),x,121)", "FORMAT_DATETIME('%Y-%m-%d %H:%M:%E3S', x)"},
		{dPostgres, "CONVERT(VARCHAR(19),x,126)", `TO_CHAR(x, 'YYYY-MM-DD"T"HH24:MI:SS')`},
		{dSQLite, "CONVERT(VARCHAR(23),x,126)", "CASE WHEN SUBSTR(strftime('%Y-%m-%dT%H:%M:%f', x), 20, 4) = '.000' THEN strftime('%Y-%m-%dT%H:%M:%S', x) ELSE strftime('%Y-%m-%dT%H:%M:%f', x) END"},
	} {
		wantTranspiled(t, "SELECT "+tc.sql+" FROM t", dSQLServer, tc.to, "SELECT "+tc.want+" FROM t")
	}
}

func TestUUIDAndSQLiteExtremes(t *testing.T) {
	for _, tc := range []struct {
		to            keywords.SQLDialect
		uuid, extreme string
	}{
		{dPostgres, "gen_random_uuid()", "CASE WHEN a IS NULL OR b IS NULL THEN NULL ELSE LEAST(a, b) END"},
		{dOracle, "", "CASE WHEN a IS NULL OR b IS NULL THEN NULL ELSE LEAST(a, b) END"},
		{dMySQL, "UUID()", "LEAST(a, b)"},
		{dMariaDB, "UUID()", "LEAST(a, b)"},
		{dSQLServer, "", "CASE WHEN a IS NULL OR b IS NULL THEN NULL ELSE CASE WHEN a <= b THEN a ELSE b END END"},
		{dSnowflake, "UUID_STRING()", "LEAST(a, b)"},
		{dClickHouse, "generateUUIDv4()", "CASE WHEN a IS NULL OR b IS NULL THEN NULL ELSE least(a, b) END"},
		{dRedshift, "", "CASE WHEN a IS NULL OR b IS NULL THEN NULL ELSE LEAST(a, b) END"},
		{dSQLite, "", ""},
		{dBigQuery, "GENERATE_UUID()", "LEAST(a, b)"},
	} {
		if tc.to != dSQLServer {
			if tc.uuid == "" {
				wantRefusal(t, "SELECT NEWID()", dSQLServer, tc.to, "NEWID")
			} else {
				wantTranspiled(t, "SELECT NEWID()", dSQLServer, tc.to, "SELECT "+tc.uuid)
			}
		}
		if tc.to != dSQLite {
			wantTranspiled(t, "SELECT min(a,b), max(x) FROM t", dSQLite, tc.to, "SELECT "+tc.extreme+", max(x) FROM t")
		}
	}
}

func TestSmallRefusals(t *testing.T) {
	for _, tc := range []dateCase{
		{dSnowflake, dOracle, "NVL2(x,'',2)", "NVL2"},
		{dClickHouse, dPostgres, "toDate(1+2)", "TODATE"},
		{dSnowflake, dPostgres, "DIV0(a, random())", "DIV0"},
		{dOracle, dMySQL, "DECODE(f(),1,x,2,y)", "DECODE"},
		{dOracle, dPostgres, "DECODE(x,f(),y,z)", "DECODE"},
		{dClickHouse, dPostgres, "minIf(x,c)", "minIf"},
		{dClickHouse, dBigQuery, "maxIf(x,c)", "maxIf"},
		{dClickHouse, dSnowflake, "avgIf(x,c)", "avgIf"},
		{dClickHouse, dRedshift, "any(x)", "any"},
		{dSQLServer, dMySQL, "CHARINDEX('',x)", "CHARINDEX"},
		{dSQLServer, dPostgres, "CHARINDEX(a,x)", "CHARINDEX"},
		{dSQLServer, dOracle, "CHARINDEX('x',s,f())", "CHARINDEX"},
		{dSQLServer, dPostgres, "CHARINDEX('x',f(),2)", "CHARINDEX"},
		{dSQLServer, dPostgres, "CONVERT(VARCHAR(10),x,101)", "101"},
		{dSQLServer, dPostgres, "CONVERT(CHAR(4),x,23)", "23"},
		{dSQLServer, dMySQL, "CONVERT(INT,x,23)", "CONVERT"},
		{dSQLServer, dMySQL, "CONVERT(VARCHAR(30),x,121)", "121"},
		{dSQLServer, dPostgres, "CONVERT(VARCHAR(n),x)", "CONVERT"},
		{dSQLServer, dPostgres, "TRY_CONVERT(INT,x)", "TRY_CONVERT"},
		{dSQLServer, dSnowflake, "TRY_CAST(12 AS INT)", "TRY_CAST"},
		{dSQLServer, dSnowflake, "TRY_CONVERT(INT,12)", "TRY_CONVERT"},
		{dSQLServer, dBigQuery, "TRY_CONVERT(INT,x,23)", "TRY_CONVERT"},
		{dSQLServer, dRedshift, "TRY_CAST(x AS INT)", "TRY_CAST"},
		{dSQLServer, dOracle, "DB_NAME()", "DB_NAME"},
		{dSQLServer, dPostgres, "DB_NAME(1)", "DB_NAME"},
		{dMySQL, dSQLServer, "DATABASE()", "DATABASE"},
		{dSQLite, dSQLServer, "max(a,b,c)", "MAX"},
		{dSQLite, dPostgres, "min(a,random())", "MIN"},
	} {
		wantRefusal(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, tc.want)
	}
	_, err := Transpile("SELECT minIf(x,c), maxIf(x,c), avgIf(x,c) FROM t", dClickHouse, dPostgres)
	var many *UnsupportedConstructsError
	if !errors.As(err, &many) || len(many.Errors) != 3 {
		t.Fatalf("Expected three refusals, got %v", err)
	}
}

func TestConditionalCallsFromClickHouse(t *testing.T) {
	wantTranspiled(t, "SELECT if(a > 1, 2, 3) FROM t", dClickHouse, dPostgres, "SELECT CASE WHEN a > 1 THEN 2 ELSE 3 END FROM t")
	wantRefusal(t, "SELECT sumIf(x, c) FROM t", dClickHouse, dPostgres, "sumIf")
}
