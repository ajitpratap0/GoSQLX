// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

var chFormTargets = []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLite, dSQLServer, dOracle, dSnowflake, dBigQuery, dRedshift, dGeneric}

func TestClickHouseOutputFormat(t *testing.T) {
	for _, to := range chFormTargets {
		for _, format := range []string{"JSON", "CSV", "TabSeparated"} {
			wantTranspiled(t, "SELECT a FROM t FORMAT "+format, dClickHouse, to, "SELECT a FROM t")
		}
		wantRefusal(t, "SELECT a FROM t FORMAT Null", dClickHouse, to, "ClickHouse FORMAT Null")
	}
	wantRefusal(t, "INSERT INTO t FORMAT CSV", dClickHouse, dPostgres, "SETTINGS")
}

func TestClickHouseSettings(t *testing.T) {
	const limits = " SETTINGS max_threads=2, max_block_size=4, max_memory_usage=8, max_execution_time=1, max_bytes_before_external_group_by=1, max_bytes_before_external_sort=1, use_uncompressed_cache=0, optimize_read_in_order=1, log_queries=1, log_comment='test', readonly=1, priority=1, queue_max_wait_ms=5"
	for _, to := range chFormTargets {
		wantTranspiled(t, "SELECT a FROM t"+limits, dClickHouse, to, "SELECT a FROM t")
		wantTranspiled(t, "INSERT INTO t SETTINGS async_insert=1, wait_for_async_insert=1 VALUES (1)", dClickHouse, to, "INSERT INTO t VALUES (1)")
		wantRefusal(t, "SELECT a FROM t SETTINGS max_execution_time=1,timeout_overflow_mode='break'", dClickHouse, to, "ClickHouse setting timeout_overflow_mode")
		wantRefusal(t, "INSERT INTO t SETTINGS distributed_product_mode='deny' VALUES (1)", dClickHouse, to, "ClickHouse setting distributed_product_mode")
	}
	_, err := Transpile("SELECT a FROM t FINAL SETTINGS join_use_nulls=1, max_threads=2, distributed_product_mode='allow'", dClickHouse, dPostgres)
	several, ok := errors.AsType[*UnsupportedConstructsError](err)
	if !ok || len(several.Errors) != 3 || several.Errors[0].Construct != "ClickHouse FINAL" || several.Errors[1].Construct != "ClickHouse setting join_use_nulls" || several.Errors[2].Construct != "ClickHouse setting distributed_product_mode" {
		t.Errorf("unexpected refusals: %v", err)
	}
}

func TestClickHouseScalarWith(t *testing.T) {
	for _, to := range chFormTargets {
		wantTranspiled(t, "WITH 2+3 AS k SELECT k * x FROM (SELECT x FROM t) d WHERE x > k", dClickHouse, to, "SELECT (2 + 3) * x FROM (SELECT x FROM t) d WHERE x > 2 + 3")
		wantRefusal(t, "WITH (1,2) AS v SELECT v", dClickHouse, to, "ClickHouse WITH")
		wantRefusal(t, "WITH 1 AS x SELECT x FROM t", dClickHouse, to, "ClickHouse WITH")
	}
	for _, tc := range []struct{ sql, want string }{
		{"WITH 1 AS k SELECT k", "SELECT 1 AS k"},
		{"WITH 3 AS k SELECT 1 LIMIT k", "SELECT 1 LIMIT 3"},
		{"WITH (SELECT count(*) FROM t) AS n SELECT n+n", "SELECT (SELECT count(*) FROM t) + (SELECT count(*) FROM t)"},
		{"WITH 1 AS k, k+2 AS n SELECT n * 3", "SELECT (1 + 2) * 3"},
		{"WITH (SELECT count(*) FROM t) AS n SELECT n", "SELECT (SELECT count(*) FROM t) AS n"},
		{"WITH c AS (SELECT a FROM t) SELECT a FROM c", "WITH c AS (SELECT a FROM t) SELECT a FROM c"},
		{"WITH 1 AS k, c AS (SELECT a FROM t) SELECT k+a FROM c", "WITH c AS (SELECT a FROM t) SELECT 1 + a FROM c"},
		{"WITH 1 AS k SELECT k, (SELECT k FROM t)", "SELECT 1 AS k, (SELECT k FROM t)"},
		{"WITH 1 AS k SELECT k+1 AS a, a*3", "SELECT 1 + 1 AS a, (1 + 1) * 3"},
		{"WITH random() AS r SELECT r", "SELECT random() AS r"},
	} {
		wantTranspiled(t, tc.sql, dClickHouse, dPostgres, tc.want)
	}
	for _, sql := range []string{
		"WITH 1 AS x SELECT x FROM (SELECT x FROM t) d",
		"WITH 1 AS x SELECT x AS x",
		"WITH rand() AS r SELECT r",
		"WITH k+1 AS n SELECT 2 AS k,n",
		"WITH tuple(1,2) AS x SELECT x",
		"WITH random() AS x SELECT x, x",
		"WITH random() AS x SELECT x AS y, y+1",
		"WITH (SELECT a FROM t) AS x SELECT x",
		"WITH (SELECT count(*) FROM t GROUP BY a) AS x SELECT x",
		"WITH (SELECT count(*) FROM t LIMIT 0) AS x SELECT x",
		"WITH (SELECT max(a) FROM t) AS x SELECT x",
		"WITH 1 AS k SELECT count(*) GROUP BY k",
		"WITH 2 AS k SELECT 1 ORDER BY k",
		"WITH random() AS r, r+1 AS a SELECT a,r",
	} {
		wantRefusal(t, sql, dClickHouse, dPostgres, "ClickHouse WITH")
	}
}

func TestClickHouseJoinForms(t *testing.T) {
	for _, to := range chFormTargets {
		for _, tc := range []struct{ kind, op string }{{"SEMI", "EXISTS"}, {"ANTI", "NOT EXISTS"}} {
			wantTranspiled(t, "SELECT a.x FROM a LEFT "+tc.kind+" JOIN b ON a.id=b.id", dClickHouse, to, "SELECT a.x FROM a WHERE "+tc.op+" (SELECT 1 FROM b WHERE a.id = b.id)")
		}
		for _, kind := range []string{"ANY", "ASOF"} {
			wantRefusal(t, "SELECT a.x FROM a "+kind+" JOIN b ON a.id=b.id", dClickHouse, to, kind+" JOIN")
		}
		wantTranspiled(t, "SELECT a.x FROM a GLOBAL JOIN b ON a.id=b.id WHERE a.x GLOBAL NOT IN (SELECT x FROM c)", dClickHouse, to, "SELECT a.x FROM a INNER JOIN b ON a.id = b.id WHERE a.x NOT IN (SELECT x FROM c)")
	}
	wantTranspiled(t, "SELECT a.x FROM a LEFT SEMI JOIN b ON a.id=b.id LEFT ANTI JOIN c ON a.id=c.id", dClickHouse, dPostgres, "SELECT a.x FROM a WHERE EXISTS (SELECT 1 FROM b WHERE a.id = b.id) AND NOT EXISTS (SELECT 1 FROM c WHERE a.id = c.id)")
	wantTranspiled(t, "SELECT a.x FROM a LEFT ANTI JOIN b z ON a.id=z.id WHERE a.x=1 OR a.x=2", dClickHouse, dPostgres, "SELECT a.x FROM a WHERE (a.x = 1 OR a.x = 2) AND NOT EXISTS (SELECT 1 FROM b z WHERE a.id = z.id)")
	for _, sql := range []string{
		"SELECT * FROM a LEFT SEMI JOIN b ON a.id=b.id",
		"SELECT x FROM a LEFT SEMI JOIN b ON a.id=b.id",
		"SELECT b.x FROM a LEFT SEMI JOIN b ON a.id=b.id",
		"SELECT b.x FROM a LEFT SEMI JOIN b z ON a.id=z.id",
		"SELECT z.x FROM a LEFT SEMI JOIN b z ON a.id=z.id",
		"SELECT a.x FROM a LEFT SEMI JOIN b ON a.id=b.id RIGHT JOIN c ON a.id=c.id",
		"SELECT a.x FROM a LEFT SEMI JOIN b ON id=b.id",
		"SELECT a.x FROM a LEFT SEMI JOIN b ON a.id=b.id WHERE b.x>0",
		"SELECT a.x FROM a LEFT SEMI JOIN b ON a.id=b.id ORDER BY b.x",
		"SELECT a.x FROM a LEFT SEMI JOIN b USING (id)",
		"SELECT a.x FROM a RIGHT SEMI JOIN b ON a.id=b.id",
	} {
		wantRefusal(t, sql, dClickHouse, dPostgres, "SEMI JOIN")
	}
}

func TestClickHouseAny(t *testing.T) {
	for _, tc := range []struct {
		to              keywords.SQLDialect
		column, literal string
	}{
		{dPostgres, "MIN", "MIN"}, {dSQLite, "MIN", "MIN"}, {dMariaDB, "MIN", "MIN"}, {dSQLServer, "MIN", "MIN"}, {dGeneric, "MIN", "MIN"},
		{dMySQL, "MIN", "ANY_VALUE"}, {dSnowflake, "MIN", "ANY_VALUE"},
		{dOracle, "ANY_VALUE", "ANY_VALUE"}, {dBigQuery, "ANY_VALUE", "ANY_VALUE"}, {dRedshift, "ANY_VALUE", "ANY_VALUE"},
	} {
		for _, fn := range []string{"any", "anyLast"} {
			wantTranspiled(t, "SELECT k, "+fn+"(x), "+fn+"(1) FROM t GROUP BY k", dClickHouse, tc.to, "SELECT k, "+tc.column+"(x), "+tc.literal+"(1) FROM t GROUP BY k")
			wantRefusal(t, "SELECT "+fn+"(x) FROM t", dClickHouse, tc.to, "ClickHouse "+fn+"()")
		}
	}
	wantRefusal(t, "SELECT anyLast(x) OVER () FROM t GROUP BY k", dClickHouse, dPostgres, "ClickHouse anyLast()")
	wantRefusal(t, "SELECT k, (SELECT any(x) FROM u) FROM t GROUP BY k", dClickHouse, dPostgres, "ClickHouse any()")
	wantTranspiled(t, "SELECT (SELECT any(x) FROM u GROUP BY k) FROM t", dClickHouse, dPostgres, "SELECT (SELECT MIN(x) FROM u GROUP BY k) FROM t")
	wantTranspiled(t, "SELECT `any`(x), `anyLast`(x) FROM t GROUP BY k", dClickHouse, dPostgres, `SELECT "any"(x), "anyLast"(x) FROM t GROUP BY k`)
	wantTranspiled(t, "SELECT anyLast(x) FROM t GROUP BY k", dMySQL, dPostgres, "SELECT anyLast(x) FROM t GROUP BY k")
}

func TestClickHouseColumnWords(t *testing.T) {
	for _, tc := range []struct {
		to          keywords.SQLDialect
		left, right string
	}{
		{dMySQL, "`", "`"}, {dMariaDB, "`", "`"}, {dBigQuery, "`", "`"}, {dSQLServer, "[", "]"},
		{dPostgres, `"`, `"`}, {dOracle, `"`, `"`}, {dSQLite, `"`, `"`}, {dSnowflake, `"`, `"`}, {dRedshift, `"`, `"`}, {dGeneric, `"`, `"`},
	} {
		for _, word := range []string{"partition", "table", "index", "database", "column", "rows", "view", "key", "default"} {
			q := tc.left + word + tc.right
			wantTranspiled(t, "SELECT "+word+" FROM t WHERE "+word+" > 0 GROUP BY "+word, dClickHouse, tc.to, "SELECT "+q+" FROM t WHERE "+q+" > 0 GROUP BY "+q)
		}
	}
	wantTranspiled(t, "SELECT t.partition FROM t WHERE t.table > 1 GROUP BY t.partition ORDER BY t.partition", dClickHouse, dPostgres, `SELECT t."partition" FROM t WHERE t."table" > 1 GROUP BY t."partition" ORDER BY t."partition"`)
	wantTranspiled(t, "SELECT partition FROM t ORDER BY partition", dClickHouse, dMySQL, "SELECT `partition` FROM t ORDER BY CASE WHEN `partition` IS NULL THEN 1 ELSE 0 END, `partition`")
	wantTranspiled(t, "SELECT rank FROM t", dClickHouse, dMySQL, "SELECT `rank` FROM t")
	wantTranspiled(t, "SELECT x AS partition FROM t ORDER BY partition", dClickHouse, dOracle, `SELECT x AS "partition" FROM t ORDER BY "partition"`)
}

func TestClickHouseParametricAggregates(t *testing.T) {
	for _, to := range chFormTargets {
		// Without groups an empty table gives NaN in ClickHouse.
		wantRefusal(t, "SELECT quantileExactInclusive(0.9)(x) FROM t", dClickHouse, to, "ClickHouse quantileExactInclusive(...)(...)")
		const tail = " FROM t GROUP BY k"
		const sql = "SELECT quantileExactInclusive(0.9)(x)" + tail
		switch to {
		case dPostgres, dOracle, dSnowflake, dRedshift:
			wantTranspiled(t, sql, dClickHouse, to, "SELECT PERCENTILE_CONT(0.9) WITHIN GROUP (ORDER BY x)"+tail)
		default:
			wantRefusal(t, sql, dClickHouse, to, "ClickHouse quantileExactInclusive(...)(...)")
		}
		for _, tc := range []struct{ expr, name string }{
			{"quantile(0.9)(x)", "quantile(...)(...)"}, {"quantile(x)", "quantile()"},
			{"groupUniqArray(x)", "groupUniqArray()"}, {"topK(2)(x)", "topK(...)(...)"},
			{"windowFunnel(60)(ts,a,b)", "windowFunnel(...)(...)"}, {"sequenceMatch('(?1)(?2)')(ts,a,b)", "sequenceMatch(...)(...)"},
			{"quantileExactInclusive(0.1,0.2)(x)", "quantileExactInclusive(...)(...)"},
			{"quantileExactInclusive(2)(x)", "quantileExactInclusive(...)(...)"},
			{"quantileExactInclusive(p)(x)", "quantileExactInclusive(...)(...)"},
			{"arrayMap(x -> x+1,arr)", "lambda ->"},
		} {
			wantRefusal(t, "SELECT "+tc.expr+" FROM t", dClickHouse, to, "ClickHouse "+tc.name)
		}
		for _, tc := range []struct{ tail, name string }{{" FINAL", "FINAL"}, {" SAMPLE 0.1", "SAMPLE"}, {" ORDER BY x WITH FILL", "WITH FILL"}, {" GROUP BY x WITH TOTALS", "WITH TOTALS"}} {
			wantRefusal(t, "SELECT x FROM t"+tc.tail, dClickHouse, to, tc.name)
		}
	}
	wantTranspiled(t, "SELECT `quantile`(x) FROM t", dClickHouse, dPostgres, `SELECT "quantile"(x) FROM t`)
	wantTranspiled(t, "SELECT quantile(x), topK(x) FROM t", dMySQL, dPostgres, "SELECT quantile(x), topK(x) FROM t")
}

func TestClickHouseCombinedRefusals(t *testing.T) {
	const sql = "SELECT quantile(0.5)(x), anyLast(x), groupUniqArray(x), arrayMap(x -> x+1, arr) FROM t SETTINGS join_use_nulls=1"
	for _, to := range chFormTargets {
		_, err := Transpile(sql, dClickHouse, to)
		all, ok := errors.AsType[*UnsupportedConstructsError](err)
		want := []string{"ClickHouse quantile(...)(...)", "ClickHouse anyLast()", "ClickHouse groupUniqArray()", "ClickHouse lambda ->", "ClickHouse setting join_use_nulls"}
		if !ok || len(all.Errors) != len(want) {
			t.Errorf("%s: %v", to, err)
			continue
		}
		for i, e := range all.Errors {
			if e.Construct != want[i] || e.Target != to || e.Pos.Line != 1 || e.Pos.Column == 0 || e.Hint == "" || e.Output {
				t.Errorf("%s refusal %d: %+v", to, i, e)
			}
		}
	}
}
