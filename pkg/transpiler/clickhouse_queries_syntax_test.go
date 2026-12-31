// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transpiler

import "testing"

func TestClickHouseQuerySettingsAndInsertTargetRefusals(t *testing.T) {
	for _, tt := range []struct{ sql, form string }{
		{"SELECT * FROM (SELECT 1 SETTINGS max_threads = 1)", "ClickHouse query SETTINGS"},
		{"INSERT INTO t SELECT 1 SETTINGS max_threads = 1", "ClickHouse query SETTINGS"},
		{"SELECT 1 SETTINGS additional_table_filters = {'t': 'a = 1'}", "SETTINGS map literal"},
		{"INSERT INTO t (c0.c1, n.a) VALUES (1, 2)", "dotted ClickHouse INSERT column"},
		{"INSERT INTO FUNCTION file('a.csv') PARTITION BY x SELECT 1 AS x", "INSERT INTO FUNCTION PARTITION BY"},
	} {
		wantRefusal(t, tt.sql, dClickHouse, dPostgres, tt.form)
	}
}

func TestClickHouseQueryExpressionRefusals(t *testing.T) {
	for _, tt := range []struct{ sql, form string }{
		{"SELECT (1 AS x) + x", "AS alias inside an expression"},
		{"SELECT (abs(1) AS x)", "AS alias inside an expression"},
		{"SELECT [')' AS a, a + 'x']", "AS alias inside an expression"},
		{"SELECT ()", "empty tuple literal"},
		{"SELECT ((1,), 2)", "single-element tuple literal"},
		{"SELECT 0x1.8p1, 0b101, 1_000.", "hexadecimal floating-point literal"},
	} {
		wantRefusal(t, tt.sql, dClickHouse, dPostgres, tt.form)
	}
}

func TestClickHouseQueryExplainAndTableFunctionRefusals(t *testing.T) {
	wantRefusal(t, "SELECT explain FROM (EXPLAIN actions = 1 SELECT 1)", dClickHouse, dPostgres, "EXPLAIN subquery")
	wantRefusal(t, "SELECT * FROM mysql('h', 'd', 't', 'u', 'p', SETTINGS connect_timeout = 1)",
		dClickHouse, dPostgres, "table function SETTINGS argument")
}

func TestClickHouseQueryJSONPathRefusals(t *testing.T) {
	wantRefusal(t, "SELECT json.a.b[].c FROM t", dClickHouse, dPostgres, "JSON [] path access")
	wantRefusal(t, "SELECT json.@a FROM t", dClickHouse, dPostgres, "JSON .@ path access")
}

func TestClickHouseQueryArrayJoinsFillAndTotalsRefusals(t *testing.T) {
	wantRefusal(t, "SELECT * FROM t ARRAY JOIN a AS b INNER JOIN u ON b = u.b",
		dClickHouse, dPostgres, "ARRAY JOIN")
	wantRefusal(t, "SELECT a FROM t ORDER BY a WITH FILL STALENESS 3", dClickHouse, dPostgres, "WITH FILL STALENESS")
	wantRefusal(t, "SELECT count() FROM t WITH TOTALS", dClickHouse, dPostgres, "WITH TOTALS")
}

func TestClickHouseQueryPipeTranslations(t *testing.T) {
	const sql = "FROM t |> WHERE a = 1"
	wantRefusal(t, sql, dClickHouse, dPostgres, "ClickHouse pipe syntax (|>)")
	wantRefusal(t, "FROM t", dClickHouse, dPostgres, "ClickHouse bare FROM query")
	wantTranspiled(t, sql, dClickHouse, dBigQuery, sql)
	wantTranspiled(t, sql, dBigQuery, dClickHouse, sql)
	wantRefusal(t, "FROM t |> LEFT ARRAY JOIN a", dClickHouse, dBigQuery, "pipe ARRAY JOIN")
	wantRefusal(t, "FROM t |> RENAME a AS b", dBigQuery, dClickHouse, "pipe RENAME")
}

func TestClickHouseQueryExpressionVariantRefusals(t *testing.T) {
	wantRefusal(t, "SELECT a FROM t WHERE a AS b", dClickHouse, dPostgres, "AS alias inside an expression")
	wantRefusal(t, "SELECT a FROM t ORDER BY a AS b", dClickHouse, dPostgres, "AS alias inside an expression")
	wantRefusal(t, "SELECT (1, 2,)", dClickHouse, dPostgres, "tuple trailing comma")
	wantRefusal(t, "SELECT 0x1.8", dClickHouse, dPostgres, "hexadecimal floating-point literal")
}

func TestClickHouseQuerySettingsPlacementRefusals(t *testing.T) {
	wantRefusal(t, "SELECT 1 SETTINGS max_threads = 1 UNION ALL SELECT 2",
		dClickHouse, dPostgres, "ClickHouse query SETTINGS")
	wantRefusal(t, "INSERT INTO t (SELECT 1) SETTINGS max_threads = 1",
		dClickHouse, dPostgres, "ClickHouse INSERT source SETTINGS")
}
