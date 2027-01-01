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

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// A name the source delimits stays delimited when the target reserves it,
// although the source's engine does not.
func TestTranspileQuotedNamesReservedInTarget(t *testing.T) {
	for _, tt := range []struct {
		from, to keywords.SQLDialect
		sql      string
		want     string
	}{
		{dMySQL, dOracle, "SELECT `date` FROM t", `SELECT "date" FROM t`},
		{dMySQL, dOracle, "SELECT t.`date`, `size`.x, `_id` FROM `file` AS `size`", `SELECT t."date", "size".x, "_id" FROM "file" "size"`},
		{dMySQL, dOracle, "INSERT INTO t (`date`, a) VALUES (1, 2)", `INSERT INTO t ("date", a) VALUES (1, 2)`},
		{dMySQL, dOracle, "UPDATE `file` SET `date` = 1, `size` = 2 WHERE `level` = 1", `UPDATE "file" SET "date" = 1, "size" = 2 WHERE "level" = 1`},
		{dMySQL, dOracle, "DELETE FROM `file` WHERE `file`.`date` = 1", `DELETE FROM "file" WHERE "file"."date" = 1`},
		{
			dMySQL, dOracle, "CREATE TABLE `file` (`date` INT PRIMARY KEY, `size` INT, CONSTRAINT `mode` UNIQUE (`size`))",
			`CREATE TABLE "file" ("date" INT PRIMARY KEY, "size" INT, CONSTRAINT "mode" UNIQUE ("size"))`,
		},
		{dMySQL, dOracle, "CREATE VIEW v (`date`) AS SELECT a FROM t", `CREATE VIEW v ("date") AS SELECT a FROM t`},
		{dMySQL, dOracle, "ALTER TABLE t ADD COLUMN `date` INT", `ALTER TABLE t ADD "date" INT`},
		{dSQLServer, dMySQL, "SELECT [rank], [system], [row_number], [a] FROM [groups]", "SELECT `rank`, `system`, `row_number`, a FROM `groups`"},
		{
			dSQLServer, dMySQL, "CREATE TABLE t ([rank] INT, FOREIGN KEY ([rank]) REFERENCES [groups] ([system]))",
			"CREATE TABLE t (`rank` INT, FOREIGN KEY (`rank`) REFERENCES `groups` (`system`))",
		},
		{dSQLServer, dMariaDB, "SELECT [vector], [rank] FROM t", "SELECT `vector`, `rank` FROM t"},
		{dMySQL, dSQLServer, "SELECT `external`, `percent` FROM `plan`", "SELECT [external], [percent] FROM [plan]"},
		{dMySQL, dPostgres, "SELECT `window`, `analyse`, `verbose` FROM t", `SELECT "window", "analyse", "verbose" FROM t`},
		{
			dSQLServer, dPostgres, "WITH [window] ([analyse]) AS (SELECT 1) SELECT w.[analyse] AS [verbose] FROM [window] w",
			`WITH "window" ("analyse") AS (SELECT 1) SELECT w."analyse" AS "verbose" FROM "window" w`,
		},
		{dMySQL, dPostgres, "SELECT `window`.a FROM t AS `window` WHERE a = 1", `SELECT "window".a FROM t "window" WHERE a = 1`},
		{dSQLServer, dSQLite, "SELECT [glob], [nothing], [raise] FROM [filter]", `SELECT "glob", "nothing", "raise" FROM "filter"`},
		{dSQLServer, dClickHouse, "SELECT a, [rank] FROM t [settings] WHERE a = 1", `SELECT a, rank FROM t "settings" WHERE a = 1`},
		{dMySQL, dSnowflake, "SELECT `account` FROM `issue`", `SELECT "account" FROM "issue"`},
		{dMySQL, dBigQuery, "SELECT `hash` FROM `new`", "SELECT `hash` FROM `new`"},
		// A function: "repeat" is PostgreSQL's own, `plan` can only be a
		// stored one.
		{dPostgres, dMySQL, `SELECT "repeat"(a, 2) FROM t`, "SELECT repeat(a, 2) FROM t"},
		{dMySQL, dSQLServer, "SELECT `plan`(a) FROM t", "SELECT [plan](a) FROM t"},
	} {
		got, err := Transpile(tt.sql, tt.from, tt.to)
		if err != nil {
			t.Errorf("%s to %s: %s: %v", tt.from, tt.to, tt.sql, err)
		} else if got != tt.want {
			t.Errorf("%s to %s: %s\n got %s\nwant %s", tt.from, tt.to, tt.sql, got, tt.want)
		}
	}
	// Written bare, the name has no letter case to quote.
	if _, err := Transpile("SELECT date FROM t", dMySQL, dOracle); err == nil || !strings.Contains(err.Error(), "reserved in Oracle") {
		t.Errorf("bare date to Oracle: %v", err)
	}
}

func TestTranspileOracleLengthUnits(t *testing.T) {
	for _, tt := range []struct {
		typ  string
		to   keywords.SQLDialect
		want string // "" is a refusal
	}{
		{"VARCHAR2(20 BYTE)", dPostgres, "VARCHAR(20)"},
		{"VARCHAR2(20 BYTE)", dMySQL, "VARCHAR(20)"},
		{"VARCHAR2(20 BYTE)", dSQLite, ""},
		{"VARCHAR(20 BYTE)", dPostgres, "VARCHAR(20)"},
		{"VARCHAR(20 CHAR)", dMariaDB, "VARCHAR(20)"},
		{"VARCHAR(20 CHAR)", dSQLServer, "NVARCHAR(20)"},
		{"CHAR(4 CHAR)", dPostgres, "CHAR(4)"},
		{"CHAR(4 CHAR)", dMySQL, "CHAR(4)"},
		{"CHAR(4 CHAR)", dSQLServer, "NCHAR(4)"},
		{"CHAR(4 BYTE)", dSQLServer, "CHAR(4)"},
		{"CHAR(4 BYTE)", dPostgres, ""},
		{"CHAR(4 BYTE)", dMySQL, ""},
		{"CHAR(4 BYTE)", dMariaDB, ""},
		{"CHAR(4 BYTE)", dClickHouse, ""},
		{"CHAR(4 BYTE)", dSQLite, ""},
	} {
		for _, stmt := range []string{"CREATE TABLE t (a %)", "ALTER TABLE t ADD a %"} {
			got, err := Transpile(strings.Replace(stmt, "%", tt.typ, 1), dOracle, tt.to)
			want := strings.Replace(stmt, "%", tt.want, 1)
			if tt.want == "" {
				if err == nil {
					t.Errorf("%s to %s: %s, want a refusal", tt.typ, tt.to, got)
				}
			} else if strings.ReplaceAll(got, "ADD COLUMN", "ADD") != want || err != nil {
				t.Errorf("%s to %s: %s %v, want %s", tt.typ, tt.to, got, err, want)
			}
		}
	}
}
