// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestRowSources(t *testing.T) {
	const pg = "SELECT g.n FROM generate_series(1, 5, 2) g(n)"
	const cte = "SELECT g.n FROM (WITH RECURSIVE s (n) AS (SELECT 1 UNION ALL SELECT n + 2 FROM s WHERE n + 2 <= 5) SELECT n FROM s) g"
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dPostgres, dMySQL, pg, cte},
		{dPostgres, dSQLite, pg, cte},
		{dPostgres, dSnowflake, pg, cte},
		{dPostgres, dOracle, pg, "SELECT g.n FROM (SELECT 1 + (LEVEL - 1) * 2 AS n FROM dual CONNECT BY LEVEL <= 3) g"},
		{dPostgres, dMariaDB, pg, "SELECT g.n FROM (SELECT seq AS n FROM seq_1_to_5_step_2) g"},
		{dPostgres, dSQLServer, "SELECT g FROM t CROSS JOIN generate_series(t.lo,t.hi) g", "SELECT g FROM t CROSS APPLY GENERATE_SERIES(t.lo, t.hi, 1) g(g)"},
		{dPostgres, dSQLServer, pg, "SELECT g.n FROM GENERATE_SERIES(1, 5, 2) g(n)"},
		{dPostgres, dClickHouse, pg, "SELECT g.n FROM (SELECT 1 + toInt128(number) * 2 AS n FROM numbers(0, 3)) g"},
		{dPostgres, dClickHouse, "SELECT n FROM generate_series(2,4) AS n", "SELECT n FROM (SELECT number AS n FROM numbers(2, 3)) n"},
		{dPostgres, dMariaDB, "SELECT g FROM generate_series(8,1,-2) g", "SELECT g FROM (SELECT seq AS g FROM seq_8_to_2_step_2) g"},
		{dPostgres, dSQLite, "SELECT g FROM generate_series(5,1,-2) g", "SELECT g FROM (WITH RECURSIVE s (n) AS (SELECT 5 UNION ALL SELECT n - 2 FROM s WHERE n - 2 >= 1) SELECT n AS g FROM s) g"},
		{dPostgres, dOracle, "SELECT * FROM generate_series(3,1) g", "SELECT * FROM (SELECT 3 + (LEVEL - 1) * 1 AS g FROM dual WHERE 1 = 0 CONNECT BY LEVEL <= 0) g"},
		{dPostgres, dSQLServer, "SELECT g FROM t JOIN generate_series(1,3) g ON g=t.id", "SELECT g FROM t INNER JOIN GENERATE_SERIES(1, 3, 1) g(g) ON g = t.id"},
		{dClickHouse, dPostgres, "SELECT number FROM numbers(2,3)", "SELECT number FROM generate_series(2, 4, 1) numbers(number)"},
		{dClickHouse, dOracle, "SELECT number FROM numbers(3)", `SELECT "number" FROM (SELECT 0 + (LEVEL - 1) * 1 AS "number" FROM dual CONNECT BY LEVEL <= 3) numbers`},
		{dClickHouse, dMySQL, "SELECT number FROM numbers(0)", "SELECT number FROM (WITH RECURSIVE s (n) AS (SELECT 0 WHERE 1 = 0 UNION ALL SELECT n + 1 FROM s WHERE n + 1 <= -1) SELECT n AS number FROM s) numbers"},
		{dSnowflake, dPostgres, "SELECT ROW_NUMBER() OVER (ORDER BY SEQ4()) AS x FROM TABLE(GENERATOR(ROWCOUNT => 5))", "SELECT n AS x FROM generate_series(1, 5, 1) row_source(n)"},
		{dMariaDB, dPostgres, "SELECT seq FROM seq_1_to_10", "SELECT seq FROM seq_1_to_10"},
		{dMySQL, dPostgres, "SELECT generate_series(2,3)", "SELECT generate_series(2, 3)"},
	} {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.want)
	}
}

func TestRowSourcesRefused(t *testing.T) {
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		sql, why string
	}{
		{dPostgres, dBigQuery, "SELECT * FROM generate_series(1,3)", "GENERATE_SERIES"},
		{dPostgres, dRedshift, "SELECT * FROM generate_series(1,3)", "GENERATE_SERIES"},
		{dPostgres, dSQLServer, "SELECT generate_series(1,3)", "GENERATE_SERIES"},
		{dPostgres, dSQLite, "SELECT * FROM generate_series(a,3)", "GENERATE_SERIES"},
		{dPostgres, dOracle, "SELECT * FROM generate_series(1,3,0)", "GENERATE_SERIES"},
		{dPostgres, dClickHouse, "SELECT * FROM generate_series('2024-01-01'::date, '2024-02-01'::date, INTERVAL '1 day')", "GENERATE_SERIES"},
		{dPostgres, dMySQL, "SELECT * FROM generate_series(1,1001)", "GENERATE_SERIES"},
		{dClickHouse, dPostgres, "SELECT * FROM system.numbers LIMIT 5", "system.numbers"},
		{dClickHouse, dMySQL, "SELECT number FROM numbers(1001)", "numbers"},
		{dClickHouse, dSQLite, "SELECT number FROM numbers(k)", "numbers"},
		{dSnowflake, dPostgres, "SELECT * FROM TABLE(GENERATOR(ROWCOUNT => 3))", "GENERATOR"},
		{dSnowflake, dPostgres, "SELECT SEQ4() FROM TABLE(GENERATOR(ROWCOUNT => 3))", "SEQ4"},
		{dSnowflake, dOracle, "SELECT SEQ8() FROM TABLE(GENERATOR(ROWCOUNT => 3))", "SEQ8"},
	} {
		wantRefusal(t, tc.sql, tc.from, tc.to, tc.why)
	}
}

func TestPrewhere(t *testing.T) {
	const sql = "SELECT a FROM t PREWHERE a = 1 OR b = 2 WHERE c = 3 OR d = 4"
	for _, to := range []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLServer, dSQLite, dSnowflake, dBigQuery, dRedshift, dOracle} {
		wantTranspiled(t, sql, dClickHouse, to, "SELECT a FROM t WHERE (a = 1 OR b = 2) AND (c = 3 OR d = 4)")
	}
	wantTranspiled(t, "SELECT a FROM t PREWHERE b = 1 WHERE a > 0", dClickHouse, dPostgres, "SELECT a FROM t WHERE b = 1 AND a > 0")
	wantTranspiled(t, "SELECT * FROM (SELECT a FROM t PREWHERE b > 0) x", dClickHouse, dPostgres, "SELECT * FROM (SELECT a FROM t WHERE b > 0) x")
	wantTranspiled(t, "SELECT a AS x FROM t PREWHERE x > 0", dClickHouse, dPostgres, "SELECT a AS x FROM t WHERE a > 0")
	wantTranspiled(t, sql, dClickHouse, dClickHouse, sql)
}

func TestRowFormScreen(t *testing.T) {
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		sql      string
	}{
		{dPostgres, dSQLite, "SELECT g FROM GeNeRaTe_SeRiEs(1, 2) g"},
		{dSnowflake, dOracle, "SELECT ROW_NUMBER() OVER (ORDER BY NULL) FROM TABLE(generator(rowcount => 2))"},
		{dClickHouse, dSQLServer, "SELECT number FROM numbers(4) PREWHERE number > 0 LIMIT 1 BY number"},
		{dMariaDB, dPostgres, "SELECT LASTVAL(s), PREVIOUS VALUE FOR t"},
		{dSQLServer, dOracle, "SELECT NEXT VALUE FOR s"},
		{dOracle, dMySQL, "SELECT ROWNUM FROM a, b WHERE a.id=b.id( + )"},
	} {
		checkPrefilterEquivalent(t, tc.sql, tc.from, tc.to)
	}
	_, err := Transpile("SELECT SEQ4(), SEQ8() FROM TABLE(GENERATOR(ROWCOUNT => 10))", dSnowflake, dPostgres)
	var many *UnsupportedConstructsError
	if !errors.As(err, &many) || len(many.Errors) != 2 || many.Errors[0].Construct != "SEQ4()" || many.Errors[1].Construct != "SEQ8()" {
		t.Fatalf("expected both sequence calls, got %v", err)
	}
}
