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

package rules_test

import "testing"

// TestTranspileLocalTime covers LOCALTIME, which is a date and a time in MySQL
// and MariaDB and the time of day alone in PostgreSQL, Snowflake and
// ClickHouse (#1149).
func TestTranspileLocalTime(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "call", from: dMySQL, to: dPostgres,
			sql: "SELECT LOCALTIME() FROM t", want: "SELECT LOCALTIMESTAMP FROM t"},
		{name: "bare", from: dMariaDB, to: dPostgres,
			sql: "SELECT a FROM t WHERE b < LOCALTIME", want: "SELECT a FROM t WHERE b < LOCALTIMESTAMP"},
		{name: "precision", from: dMySQL, to: dPostgres,
			sql: "SELECT LOCALTIME(3) FROM t", want: "SELECT LOCALTIMESTAMP(3) FROM t"},
		{name: "written value", from: dMySQL, to: dPostgres,
			sql: "INSERT INTO t (a) VALUES (LOCALTIME())", want: "INSERT INTO t (a) VALUES (LOCALTIMESTAMP)"},
		{name: "column default", from: dMySQL, to: dPostgres,
			sql: "CREATE TABLE t (a TIMESTAMP DEFAULT LOCALTIME)", want: "CREATE TABLE t (a TIMESTAMP DEFAULT LOCALTIMESTAMP)"},
		{name: "Oracle", from: dMySQL, to: dOracle,
			sql: "SELECT LOCALTIME() FROM t", want: "SELECT LOCALTIMESTAMP FROM t"},
		{name: "Snowflake", from: dMySQL, to: dSnowflake,
			sql: "SELECT LOCALTIME() FROM t", want: "SELECT LOCALTIMESTAMP() FROM t"},
		{name: "ClickHouse", from: dMariaDB, to: dClickHouse,
			sql: "SELECT LOCALTIME() FROM t", want: "SELECT LOCALTIMESTAMP() FROM t"},

		{name: "PostgreSQL time of day", from: dPostgres, to: dMySQL,
			sql: "SELECT LOCALTIME, LOCALTIME(3) FROM t", want: "SELECT CURRENT_TIME, CURRENT_TIME(3) FROM t"},
		{name: "Snowflake time of day", from: dSnowflake, to: dMariaDB,
			sql: "SELECT LOCALTIME() FROM t", want: "SELECT CURRENT_TIME() FROM t"},
		{name: "ClickHouse time of day", from: dClickHouse, to: dMySQL,
			sql: "SELECT LOCALTIME() FROM t", want: "SELECT CURRENT_TIME() FROM t"},

		{name: "same meaning", from: dMySQL, to: dMariaDB,
			sql: "SELECT LOCALTIME() FROM t", want: "SELECT LOCALTIME() FROM t"},
		{name: "same meaning, time of day", from: dSnowflake, to: dPostgres,
			sql: "SELECT LOCALTIME() FROM t", want: "SELECT LOCALTIME FROM t"},
		{name: "quoted names", from: dMySQL, to: dPostgres,
			sql: "SELECT `localtime`, x.localtime, `localtime`() FROM x", want: `SELECT "localtime", x.localtime, "localtime"() FROM x`},
		{name: "alias", from: dMySQL, to: dPostgres,
			sql: "SELECT a AS `localtime` FROM t", want: `SELECT a AS "localtime" FROM t`},
	})
}
