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

func TestClickHouseStatementSettingsRefused(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{"INSERT INTO t SELECT 1 SETTINGS max_threads = 1", "ClickHouse query SETTINGS"},
		{"DROP TABLE t SYNC SETTINGS max_threads = 1", "DROP SETTINGS"},
		{"ALTER TABLE t DELETE WHERE a = 1 SETTINGS mutations_sync = 2", "ALTER TABLE SETTINGS"},
		{"DELETE FROM t WHERE a = 1 SETTINGS lightweight_deletes_sync = 2", "DELETE SETTINGS"},
		{"DELETE FROM t ON CLUSTER c WHERE a = 1", "DELETE ON CLUSTER"},
		{"CREATE VIEW v AS SELECT 1 SETTINGS max_threads = 1", "ClickHouse query SETTINGS"},
		{"DESCRIBE TABLE (SELECT 1) SETTINGS describe_compact_output = 1", "DESCRIBE SETTINGS"},
	} {
		for _, to := range chFormTargets {
			wantRefusal(t, tc.sql, dClickHouse, to, tc.name)
		}
	}
}

func TestClickHouseAlterActionsRefused(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{"ALTER TABLE t RESET SETTING max_part_loading_threads", "RESET SETTING"},
		{"ALTER TABLE t ADD COLUMN n.b Array(UInt8)", "ADD COLUMN Nested column path"},
		{"ALTER TABLE t MODIFY COLUMN c REMOVE DEFAULT", "MODIFY COLUMN REMOVE"},
		{"ALTER TABLE t MODIFY COLUMN c MODIFY SETTING min_compress_block_size = 1", "MODIFY COLUMN MODIFY SETTING"},
		{"ALTER TABLE t ADD STATISTICS c TYPE tdigest", "ADD STATISTICS"},
		{"ALTER TABLE t APPLY PATCHES", "APPLY PATCHES"},
	} {
		for _, to := range chFormTargets {
			wantRefusal(t, tc.sql, dClickHouse, to, tc.name)
		}
	}
}

func TestClickHouseCreateTableFormsRefused(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{"DROP TABLE {db:Identifier}.{t:Identifier}", "DROP identifier parameter"},
		{"CREATE TABLE {db:Identifier}.t (a UInt8) ENGINE = Memory", "parameter"},
		{"CREATE TABLE t (a UInt8, b UInt8,) ENGINE = Memory", "trailing column comma"},
		{"CREATE TABLE t (a UInt8) ENGINE = MergeTree ORDER BY ()", "ORDER BY ()"},
		{"CREATE TABLE t (a UInt8, b UInt8) ENGINE = MergeTree ORDER BY (a, b DESC)", "storage ORDER BY"},
		{"CREATE TABLE t (a UInt8 STATISTICS(tdigest)) ENGINE = MergeTree ORDER BY a", "column STATISTICS"},
		{"CREATE TABLE t ENGINE = Memory EMPTY AS SELECT 1 AS a", "EMPTY AS"},
		{"CREATE TABLE t AS numbers(10)", "AS table function"},
		{"CREATE TABLE ts ENGINE = TimeSeries", "TimeSeries"},
		{"CREATE TABLE t (a UInt8, PROJECTION p (SELECT a ORDER BY a) WITH SETTINGS (index_granularity = 1)) ENGINE = MergeTree ORDER BY a", "PROJECTION WITH SETTINGS"},
		{"ALTER TABLE t ADD PROJECTION p (SELECT a ORDER BY a) WITH SETTINGS (index_granularity = 1)", "PROJECTION WITH SETTINGS"},
	} {
		for _, to := range chFormTargets {
			wantRefusal(t, tc.sql, dClickHouse, to, tc.name)
		}
	}
}

func TestClickHouseAccessAndSchedulingRefused(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{"ALTER ROLE r SETTINGS max_threads = 1", "ALTER ROLE SETTINGS"},
		{"CREATE WORKLOAD w IN all SETTINGS max_concurrent_threads = 1", "CREATE WORKLOAD"},
		{"CREATE RESOURCE r (READ DISK d, WRITE DISK d)", "CREATE RESOURCE"},
		{"EXECUTE AS u SELECT 1", "EXECUTE AS"},
	} {
		for _, to := range chFormTargets {
			wantRefusal(t, tc.sql, dClickHouse, to, tc.name)
		}
	}
}

func TestClickHouseStatementSettingsVariantsRefused(t *testing.T) {
	for _, tc := range []struct{ sql, name string }{
		{"INSERT INTO t (SELECT 1 SETTINGS max_threads = 1)", "ClickHouse query SETTINGS"},
		{"DROP DICTIONARY d SETTINGS max_threads = 1", "DROP SETTINGS"},
		{"DROP TABLE t NO DELAY", "NO DELAY"},
		{"DELETE FROM t IN PARTITION 1 WHERE a = 1", "IN PARTITION"},
		{"CREATE MATERIALIZED VIEW v TO dst AS (SELECT 1 SETTINGS max_threads = 1)", "ClickHouse query SETTINGS"},
	} {
		for _, to := range chFormTargets {
			wantRefusal(t, tc.sql, dClickHouse, to, tc.name)
		}
	}
}
