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
