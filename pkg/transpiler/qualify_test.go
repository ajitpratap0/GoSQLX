// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestQualifyTargets(t *testing.T) {
	const sql = "SELECT a FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY a) = 1 LIMIT 3"
	for _, tc := range []struct {
		to   keywords.SQLDialect
		want string
	}{
		{dPostgres, "SELECT a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY a NULLS FIRST) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1 LIMIT 3"},
		{dMySQL, "SELECT a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY a) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1 LIMIT 3"},
		{dMariaDB, "SELECT a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY a) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1 LIMIT 3"},
		{dSQLite, "SELECT a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY a) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1 LIMIT 3"},
		{dSQLServer, "SELECT TOP 3 a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY a) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1"},
		{dOracle, "SELECT a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY a NULLS FIRST) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1 FETCH FIRST 3 ROWS ONLY"},
	} {
		wantTranspiled(t, sql, dBigQuery, tc.to, tc.want)
	}
	// Redshift requires the table alias immediately before QUALIFY.
	// https://docs.aws.amazon.com/redshift/latest/dg/r_QUALIFY_clause.html
	const native = "SELECT * FROM t x QUALIFY SUM(a) OVER () > 1"
	for _, from := range []keywords.SQLDialect{dBigQuery, dRedshift, dSnowflake, dClickHouse} {
		for _, to := range []keywords.SQLDialect{dBigQuery, dRedshift, dSnowflake, dClickHouse} {
			wantTranspiled(t, native, from, to, native)
		}
	}
}

func TestQualifyProjection(t *testing.T) {
	for _, tc := range []struct {
		from      keywords.SQLDialect
		sql, want string
	}{
		{dRedshift, "SELECT a FROM t x QUALIFY row_number() OVER (ORDER BY a) = 1",
			"SELECT a FROM (SELECT a, row_number() OVER (ORDER BY a) AS qualify_1 FROM t x) qualified WHERE qualify_1 = 1"},
		{dClickHouse, "SELECT x, row_number() OVER (ORDER BY b) AS rn FROM t QUALIFY rn = 1",
			"SELECT x, rn FROM (SELECT x, row_number() OVER (ORDER BY b) AS rn FROM t) qualified WHERE rn = 1"},
		{dBigQuery, "SELECT a FROM t QUALIFY ROW_NUMBER() OVER w = 1 WINDOW w AS (ORDER BY x)",
			"SELECT a FROM (SELECT a, ROW_NUMBER() OVER w AS qualify_1 FROM t WINDOW w AS (ORDER BY x NULLS FIRST)) qualified WHERE qualify_1 = 1"},
		{dBigQuery, "SELECT a AS x FROM t QUALIFY RANK() OVER (ORDER BY x) = 1",
			"SELECT x FROM (SELECT a AS x, RANK() OVER (ORDER BY a NULLS FIRST) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1"},
		{dSnowflake, "SELECT DISTINCT t.a FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY b) = 1 ORDER BY t.a LIMIT 2 OFFSET 1",
			"SELECT DISTINCT a FROM (SELECT t.a, ROW_NUMBER() OVER (ORDER BY b) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1 ORDER BY a LIMIT 2 OFFSET 1"},
		{dSnowflake, "SELECT a, ROW_NUMBER() OVER (ORDER BY b) AS rn FROM t QUALIFY row_number() OVER (ORDER BY b) = 1 AND b > 0 ORDER BY b",
			"SELECT a, rn FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY b) AS rn, b AS qualify_1 FROM t) qualified WHERE rn = 1 AND qualify_1 > 0 ORDER BY qualify_1"},
		{dSnowflake, "SELECT a, COUNT(*) AS n FROM t GROUP BY a HAVING COUNT(*) > 1 QUALIFY RANK() OVER (ORDER BY COUNT(*)) = 1 AND SUM(x) > 2 ORDER BY MAX(y)",
			"SELECT a, n FROM (SELECT a, COUNT(*) AS n, RANK() OVER (ORDER BY COUNT(*)) AS qualify_1, SUM(x) AS qualify_2, MAX(y) AS qualify_3 FROM t GROUP BY a HAVING COUNT(*) > 1) qualified WHERE qualify_1 = 1 AND qualify_2 > 2 ORDER BY qualify_3"},
		{dSnowflake, "SELECT a AS qualify_1 FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY x) = 1 AND b > 0 ORDER BY b+1 LIMIT 4",
			"SELECT qualify_1 FROM (SELECT a AS qualify_1, ROW_NUMBER() OVER (ORDER BY x) AS qualify_2, b AS qualify_3, b + 1 AS qualify_4 FROM t) qualified WHERE qualify_2 = 1 AND qualify_3 > 0 ORDER BY qualify_4 LIMIT 4"},
		{dSnowflake, "SELECT t.a AS x FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY b) = 1 AND x > 0 ORDER BY x+1",
			"SELECT x FROM (SELECT t.a AS x, ROW_NUMBER() OVER (ORDER BY b) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1 AND x > 0 ORDER BY x + 1"},
		{dSnowflake, "SELECT a FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY a) = 1 UNION ALL SELECT a FROM u QUALIFY RANK() OVER (ORDER BY a) <= 2 ORDER BY a",
			"SELECT a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY a) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1 UNION ALL SELECT a FROM (SELECT a, RANK() OVER (ORDER BY a) AS qualify_1 FROM u) qualified WHERE qualify_1 <= 2 ORDER BY a"},
		{dSnowflake, "WITH q AS (SELECT a FROM t) SELECT a FROM q QUALIFY ROW_NUMBER() OVER (ORDER BY a) = 1",
			"WITH q AS (SELECT a FROM t) SELECT a FROM (SELECT a, ROW_NUMBER() OVER (ORDER BY a) AS qualify_1 FROM q) qualified WHERE qualify_1 = 1"},
		{dSnowflake, "SELECT t.a FROM t QUALIFY SUM(t.b) OVER () > 2 AND RANK() OVER (ORDER BY t.c) = 1 AND t.a > 4 ORDER BY 1",
			"SELECT a FROM (SELECT t.a, SUM(t.b) OVER () AS qualify_1, RANK() OVER (ORDER BY t.c) AS qualify_2 FROM t) qualified WHERE qualify_1 > 2 AND qualify_2 = 1 AND a > 4 ORDER BY 1"},
	} {
		wantTranspiled(t, tc.sql, tc.from, dPostgres, tc.want)
	}
}

func TestQualifyRefusals(t *testing.T) {
	const tail = " FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY b) = 1"
	for _, tc := range []struct{ sql, hint string }{
		{"SELECT *" + tail, "list the columns"},
		{"SELECT t.*" + tail, "list the columns"},
		{"SELECT a + 1" + tail, "alias"},
		{"SELECT a, t.a" + tail, "distinct alias"},
		{"SELECT a AS b" + tail + " AND b > 1", "input column"},
		{"SELECT DISTINCT a" + tail + " ORDER BY b", "ORDER BY"},
		{"SELECT DISTINCT a" + tail + " AND c > 1 ORDER BY c", "ORDER BY"},
		{"SELECT a" + tail + " FOR UPDATE", "subquery"},
		{"SELECT a AS x FROM t WHERE t.x > 1 QUALIFY ROW_NUMBER() OVER (ORDER BY b) = 1 AND x > 0", "input column"},
		{"SELECT a" + tail + " AND EXISTS (SELECT 1 FROM u WHERE u.a = t.a)", "subquery"},
	} {
		if uc := wantRefusal(t, tc.sql, dSnowflake, dPostgres, "QUALIFY"); uc != nil && (!strings.Contains(uc.Hint, tc.hint) || uc.Pos.Line != 1) {
			t.Errorf("unexpected refusal for %s: %+v", tc.sql, uc)
		}
	}
	wantRefusal(t, "SELECT RAND() AS r FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY r) = 1", dBigQuery, dPostgres, "QUALIFY")
	_, err := Transpile("SELECT *"+tail+" UNION ALL SELECT a + 1"+tail, dSnowflake, dPostgres)
	var all *UnsupportedConstructsError
	if !errors.As(err, &all) || len(all.Errors) != 2 {
		t.Errorf("want both operands refused, got %v", err)
	}
}
