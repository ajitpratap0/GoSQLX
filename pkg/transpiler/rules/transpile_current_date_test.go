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

// TestTranspileQuotedCurrentDate covers a column named current_date (#1149):
// quoted, it is a name and never today's date.
func TestTranspileQuotedCurrentDate(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "MySQL to SQL Server", from: dMySQL, to: dSQLServer,
			sql: "SELECT `current_date` FROM t WHERE `current_date` > '2024-01-01'", want: "SELECT [current_date] FROM t WHERE [current_date] > '2024-01-01'"},
		{name: "MySQL to Oracle", from: dMySQL, to: dOracle,
			sql: "SELECT `current_date` FROM t", want: `SELECT "current_date" FROM t`},
		{name: "MariaDB to Oracle", from: dMariaDB, to: dOracle,
			sql: "SELECT `CURRENT_DATE` FROM t", want: `SELECT "CURRENT_DATE" FROM t`},
		{name: "ClickHouse to SQL Server", from: dClickHouse, to: dSQLServer,
			sql: "SELECT `current_date` FROM t", want: "SELECT [current_date] FROM t"},
		{name: "SQL Server to Oracle", from: dSQLServer, to: dOracle,
			sql: "SELECT [current_date] FROM t", want: `SELECT "current_date" FROM t`},
		{name: "beside the keyword", from: dMySQL, to: dSQLServer,
			sql: "SELECT `current_date`, CURRENT_DATE FROM t", want: "SELECT [current_date], CAST(GETDATE() AS DATE) FROM t"},
	})
}

// TestTranspileOracleTruncCurrentDateCall covers TRUNC(CURRENT_DATE()) read as
// Oracle: the parser accepts the parentheses, and the rewrite panicked on them.
func TestTranspileOracleTruncCurrentDateCall(t *testing.T) {
	runGapCases(t, []gapCase{
		{name: "PostgreSQL", from: dOracle, to: dPostgres,
			sql: "SELECT TRUNC(CURRENT_DATE()) FROM t", want: "SELECT CURRENT_DATE FROM t"},
		{name: "MySQL", from: dOracle, to: dMySQL,
			sql: "SELECT TRUNC(CURRENT_DATE(), 'DD') FROM t", want: "SELECT CURDATE() FROM t"},
		{name: "Redshift", from: dOracle, to: dRedshift,
			sql: "SELECT TRUNC(CURRENT_DATE()) FROM t", want: "SELECT CURRENT_DATE FROM t"},
		{name: "quoted column", from: dOracle, to: dPostgres,
			sql: `SELECT TRUNC("CURRENT_DATE") FROM t`, want: `SELECT TRUNC("CURRENT_DATE") FROM t`},
	})
}
