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
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// MD5, INSTR and a correlated COUNT give other results in ClickHouse; the
// expected results were compared on ClickHouse 26.12, PostgreSQL 17, MySQL 8.4
// and SQLite.
func TestTranspileClickHouseMeaning(t *testing.T) {
	for _, tt := range []struct {
		from, to keywords.SQLDialect
		sql      string
		want     string
	}{
		{dPostgres, dClickHouse, "SELECT md5(a) FROM t", "SELECT lower(hex(MD5(a))) FROM t"},
		{dMySQL, dClickHouse, "SELECT SHA(a), sha1(b) FROM t", "SELECT lower(hex(SHA1(a))), lower(hex(SHA1(b))) FROM t"},
		{dMySQL, dBigQuery, "SELECT MD5(a) FROM t", "SELECT TO_HEX(MD5(a)) FROM t"},
		{dBigQuery, dClickHouse, "SELECT MD5(a), TO_HEX(MD5(b)) FROM t", "SELECT MD5(a), lower(hex(MD5(b))) FROM t"},
		{dClickHouse, dBigQuery, "SELECT hex(MD5(a)) FROM t", "SELECT UPPER(TO_HEX(MD5(a))) FROM t"},
		{dClickHouse, dPostgres, "SELECT MD5(a), hex(MD5(b)) FROM t", "SELECT DECODE(MD5(a), 'hex'), UPPER(MD5(b)) FROM t"},
		{dClickHouse, dMySQL, "SELECT SHA1(a), hex(SHA1(b)), hex(c) FROM t", "SELECT UNHEX(SHA1(a)), UPPER(SHA1(b)), hex(c) FROM t"},
		{dClickHouse, dSnowflake, "SELECT MD5(a), hex(SHA1(b)) FROM t", "SELECT MD5_BINARY(a), UPPER(SHA1(b)) FROM t"},
		{dBigQuery, dRedshift, "SELECT MD5(a), TO_HEX(MD5(b)) FROM t", "SELECT FROM_HEX(MD5(a)), MD5(b) FROM t"},
		{dMySQL, dPostgres, "SELECT MD5(a) FROM t", "SELECT MD5(a) FROM t"},

		{dOracle, dClickHouse, "SELECT INSTR(a, 'x') FROM t", "SELECT positionUTF8(a, 'x') FROM t"},
		{dSQLite, dClickHouse, "SELECT instr(a, 'x') FROM t", "SELECT positionUTF8(a, 'x') FROM t"},
		{dMySQL, dClickHouse, "SELECT INSTR(a, 'x') FROM t", "SELECT positionUTF8(a, 'x') FROM t"},
		{dClickHouse, dSQLite, "SELECT INSTR(a, 'x') FROM t", "SELECT INSTR(LOWER(a), LOWER('x')) FROM t"},

		{
			dPostgres, dClickHouse, "SELECT (SELECT COUNT(*) FROM o WHERE o.uid = u.id) AS c FROM u",
			"SELECT ifNull((SELECT COUNT(*) FROM o WHERE o.uid = u.id), 0) AS c FROM u",
		},
		{
			dSQLServer, dClickHouse, "SELECT id FROM u WHERE (SELECT COUNT(*) FROM dbo.o WHERE uid = id) = 0",
			"SELECT id FROM u WHERE ifNull((SELECT COUNT(*) FROM dbo.o WHERE uid = id), 0) = 0",
		},
		{
			dPostgres, dClickHouse, "SELECT (SELECT COALESCE(SUM(x.a), 5) FROM o x JOIN p ON p.a = u.id) FROM u",
			"SELECT ifNull((SELECT COALESCE(SUM(x.a), 5) FROM o x INNER JOIN p ON p.a = u.id), 5) FROM u",
		},
		// NULL without a row, or not correlated.
		{
			dPostgres, dClickHouse, "SELECT (SELECT SUM(o.a) FROM o WHERE o.uid = u.id), (SELECT o.a FROM o WHERE o.uid = u.id) FROM u",
			"SELECT (SELECT SUM(o.a) FROM o WHERE o.uid = u.id), (SELECT o.a FROM o WHERE o.uid = u.id) FROM u",
		},
		{
			dPostgres, dClickHouse, "SELECT (SELECT COUNT(*) FROM o), (SELECT COUNT(*) + 1 FROM o WHERE o.a = 1) FROM u",
			"SELECT (SELECT COUNT(*) FROM o), (SELECT COUNT(*) + 1 FROM o WHERE o.a = 1) FROM u",
		},
		{
			dPostgres, dClickHouse, "SELECT (SELECT COUNT(*) FROM o WHERE o.uid = u.id GROUP BY o.a) FROM u",
			"SELECT (SELECT COUNT(*) FROM o WHERE o.uid = u.id GROUP BY o.a) FROM u",
		},
	} {
		got, err := Transpile(tt.sql, tt.from, tt.to)
		if err != nil {
			t.Errorf("%s to %s: %s: %v", tt.from, tt.to, tt.sql, err)
		} else if got != tt.want {
			t.Errorf("%s to %s: %s\n got %s\nwant %s", tt.from, tt.to, tt.sql, got, tt.want)
		}
	}

	for _, tt := range []struct {
		from keywords.SQLDialect
		sql  string
	}{
		{dOracle, "SELECT INSTR(a, 'x', 2) FROM t"},
		{dPostgres, "SELECT (SELECT COUNT(*) + 1 FROM o WHERE o.uid = u.id) FROM u"},
		{dPostgres, "SELECT (SELECT COALESCE(SUM(o.a), u.id) FROM o WHERE o.uid = u.id) FROM u"},
		{dMySQL, "SELECT (SELECT CASE WHEN MAX(o.a) IS NULL THEN 1 END FROM o WHERE o.uid = u.id) FROM u"},
	} {
		got, err := Transpile(tt.sql, tt.from, dClickHouse)
		var unsupported *UnsupportedConstructError
		if !errors.As(err, &unsupported) || unsupported.Hint == "" {
			t.Errorf("%s: %s: got %q, %v; want a refusal with a hint", tt.from, tt.sql, got, err)
		}
	}
}
