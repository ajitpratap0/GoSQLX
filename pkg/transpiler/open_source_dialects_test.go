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

// Include a target outside the usual support tables so a missing capability
// check cannot silently pass engine syntax through to an unchecked target.
func TestOpenSourceSyntaxRefusals(t *testing.T) {
	for _, tc := range []struct {
		from           keywords.SQLDialect
		sql, construct string
	}{
		{dPostgres, `CREATE TABLE t (a int UNIQUE NULLS NOT DISTINCT)`, "UNIQUE NULLS NOT DISTINCT"},
		{dPostgres, `CREATE TABLE t (a int, UNIQUE NULLS NOT DISTINCT (a))`, "UNIQUE NULLS NOT DISTINCT"},
		{dPostgres, `CREATE TABLE t (a int, EXCLUDE USING gist (a WITH =))`, "EXCLUDE"},
		{dPostgres, `CREATE TABLE t (a int, FOREIGN KEY (a) REFERENCES u(a) ON DELETE SET NULL (a))`, "ON DELETE SET NULL"},
		{dPostgres, `CREATE TABLE t (a int, b int GENERATED ALWAYS AS (a+1) VIRTUAL)`, "VIRTUAL"},
		{dPostgres, `CREATE TABLE t (a text COMPRESSION pglz)`, "COMPRESSION"},
		{dPostgres, `ALTER TABLE t ADD CONSTRAINT ck CHECK (a > 0) NOT VALID`, "NOT VALID"},
		{dPostgres, `CREATE TABLE t (a int, p daterange, PRIMARY KEY (a, p WITHOUT OVERLAPS))`, "WITHOUT OVERLAPS"},
		{dPostgres, `SELECT a IS JSON FROM t`, "IS JSON"},
		{dPostgres, `SELECT a IS JSON OBJECT, b IS JSON ARRAY, c IS JSON SCALAR FROM t`, "IS JSON"},
		{dPostgres, `SELECT JSON_OBJECT('a' VALUE a NULL ON NULL WITH UNIQUE KEYS RETURNING jsonb) FROM t`, "JSON_OBJECT"},
		{dPostgres, `SELECT JSON_ARRAY(a,b ABSENT ON NULL RETURNING jsonb) FROM t`, "JSON_ARRAY"},
		{dPostgres, `SELECT JSON('{"a":1}' WITH UNIQUE KEYS)`, "JSON"},
		{dPostgres, `SELECT JSON('[]')`, "JSON()"},
		{dPostgres, `UPDATE t SET arr[1] = 2`, "array subscript"},
		{dPostgres, `UPDATE t SET comp.f = 1`, "composite field"},
		{dPostgres, `INSERT INTO t (arr[1], comp.f) VALUES (2, 1)`, "composite field"},
		{dPostgres, `UPDATE t SET a = 1 RETURNING WITH (OLD AS o, NEW AS n) o.a, n.a`, "RETURNING WITH"},
		{dPostgres, `SELECT * FROM a JOIN b USING (x) AS j`, "JOIN USING"},
		{dPostgres, `SELECT ts AT LOCAL FROM t`, "AT LOCAL"},
		{dPostgres, `SELECT f(VARIADIC arr) FROM t`, "VARIADIC"},
		{dPostgres, `SELECT a IS NFC NORMALIZED FROM t`, "NFC NORMALIZED"},
		{dPostgres, `SELECT INTERVAL(3) '1 s'`, "INTERVAL"},
		{dPostgres, `SELECT U&'\0041'`, "U&"},
		{dPostgres, `CREATE TABLE t OF ty (a WITH OPTIONS PRIMARY KEY)`, "CREATE TABLE OF"},
		{dPostgres, `CREATE VIEW v WITH (security_barrier) AS SELECT a FROM t`, "CREATE VIEW WITH"},
		{dMySQL, `CREATE TABLE t IGNORE AS SELECT * FROM s`, "CREATE TABLE IGNORE"},
		{dMySQL, `CREATE TABLE t REPLACE AS SELECT * FROM s`, "CREATE TABLE REPLACE"},
		{dMySQL, `CREATE INDEX i ON t ((CAST(j->'$.a' AS UNSIGNED ARRAY)))`, "ARRAY"},
		{dMySQL, `SELECT * FROM { OJ a LEFT OUTER JOIN b ON a.id = b.id }`, "OJ"},
		{dMySQL, `CREATE TABLE t (a INT) PARTITION BY RANGE (a) SUBPARTITION BY HASH (a) (PARTITION p0 VALUES LESS THAN (10) (SUBPARTITION s0 ENGINE = InnoDB))`, "PARTITION ENGINE"},
		{dMySQL, `SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'oops'`, "SIGNAL"},
		{dMySQL, `GET DIAGNOSTICS @n = NUMBER`, "GET DIAGNOSTICS"},
		{dMySQL, `IMPORT TABLE FROM 't.sdi'`, "IMPORT TABLE"},
		{dMySQL, `ALTER INSTANCE ROTATE INNODB MASTER KEY`, "ALTER INSTANCE"},
		{dMySQL, `CLONE LOCAL DATA DIRECTORY = '/data/clone'`, "CLONE"},
		{dMariaDB, `SELECT GROUP_CONCAT(a ORDER BY b LIMIT 2) FROM t`, "GROUP_CONCAT LIMIT"},
		{dMariaDB, `SELECT JSON_ARRAYAGG(a ORDER BY b LIMIT 2) FROM t`, "JSON_ARRAYAGG LIMIT"},
		{dMariaDB, `CREATE TABLE t (v VECTOR(3) NOT NULL, VECTOR INDEX (v) M=8 DISTANCE=cosine)`, "VECTOR INDEX"},
		{dMariaDB, `CREATE TABLE t (a TEXT COMPRESSED)`, "COMPRESSED"},
		{dSQLite, `SELECT a NOT NULL FROM t`, "postfix NOT NULL"},
		{dSQLite, `INSERT INTO t(a) VALUES(1) ON CONFLICT(a) DO NOTHING ON CONFLICT DO NOTHING`, "multiple ON CONFLICT"},
		{dSQLite, `DELETE FROM t INDEXED BY i`, "DELETE INDEXED BY"},
		{dPostgres, "CREATE TABLE t (a int CHECK (a > 0) NOT VALID)", "NOT VALID"},
		{dPostgres, "INSERT INTO t VALUES(1) RETURNING WITH (NEW AS n) n.*", "RETURNING WITH"},
		{dPostgres, "DELETE FROM t RETURNING WITH (OLD AS o) o.*", "RETURNING WITH"},
	} {
		for _, to := range []keywords.SQLDialect{dBigQuery, dRedshift} {
			out, err := Transpile(tc.sql, tc.from, to)
			if err == nil || out != "" || !strings.Contains(strings.ToUpper(err.Error()), strings.ToUpper(tc.construct)) {
				t.Errorf("%s to %s: expected refusal naming %q for %q, got %q, %v", tc.from, to, tc.construct, tc.sql, out, err)
			}
		}
	}
}

func TestPostgresCompositeUpdateFrom(t *testing.T) {
	const sql = "UPDATE t SET comp.f = u.a FROM u WHERE t.id = u.id"
	for _, to := range []keywords.SQLDialect{dMySQL, dMariaDB, dSQLite} {
		if out, err := Transpile(sql, dPostgres, to); err == nil || out != "" || !strings.Contains(err.Error(), "composite field") {
			t.Errorf("target %s: %q, %v", to, out, err)
		}
	}
}

func TestPostgresVirtualRequiresGeneratedAlways(t *testing.T) {
	const sql = "CREATE TABLE t (a int, b int AS (a+1) VIRTUAL)"
	if out, err := Transpile(sql, dMariaDB, dPostgres); err == nil || out != "" || !strings.Contains(err.Error(), "VIRTUAL") {
		t.Errorf("AS-only shorthand: %q, %v", out, err)
	}
}

func TestOpenSourceSharedSyntax(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dSQLite, dPostgres, "CREATE TABLE t (a int, b int GENERATED ALWAYS AS (a+1) VIRTUAL)", "VIRTUAL"},
		{dOracle, dPostgres, "SELECT x AT LOCAL FROM t", "AT LOCAL"},
		{dPostgres, dOracle, "SELECT x AT LOCAL FROM t", "AT LOCAL"},
		{dMariaDB, dMySQL, "CREATE TABLE t REPLACE AS SELECT * FROM s", "REPLACE AS"},
		{dMySQL, dMariaDB, "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'bad'", "MESSAGE_TEXT"},
		{dMySQL, dMariaDB, "GET DIAGNOSTICS @n = NUMBER", "NUMBER"},
	} {
		out, err := Transpile(tc.sql, tc.from, tc.to)
		if err != nil || !strings.Contains(strings.ToUpper(out), tc.want) {
			t.Errorf("%s to %s: %q got %q, %v", tc.from, tc.to, tc.sql, out, err)
		}
	}
}
