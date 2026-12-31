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

package gosqlx_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

// TestNormalizeRedactsKeysAndHashes covers credentials that look like an alias
// or a name.
func TestNormalizeRedactsKeysAndHashes(t *testing.T) {
	for _, tt := range [][3]string{
		{"mysql", "CREATE USER u IDENTIFIED WITH caching_sha2_password AS 'hash'", "CREATE USER u IDENTIFIED WITH caching_sha2_password AS ?"},
		{"mysql", "ALTER USER u IDENTIFIED WITH 'plug' AS 'hash'", "ALTER USER u IDENTIFIED WITH ? AS ?"},
		{"mysql", "SELECT a AS 'lbl' FROM t", "SELECT a AS 'lbl' FROM t"},
		{"postgresql", `SELECT a FROM "https://u:pw@h/f?sig=ab"`, `SELECT a FROM "https://u:**@h/f?sig=**"`},
		{"redshift", "COPY t FROM 's3://b' WITH CREDENTIALS AS 'master_symmetric_key=pw'", "COPY t FROM ? WITH CREDENTIALS AS ?"},
		{"oracle", "GRANT CONNECT TO a, b IDENTIFIED BY pw, pw2", "GRANT CONNECT TO a, b IDENTIFIED BY ?, ?"},
		{"oracle", "ADMINISTER KEY MANAGEMENT ALTER KEYSTORE PASSWORD IDENTIFIED BY pw SET pw2", "ADMINISTER KEY MANAGEMENT ALTER KEYSTORE PASSWORD IDENTIFIED BY ? SET ?"},
		{"oracle", "SELECT a FROM t; ALTER USER u IDENTIFIED BY pw REPLACE old; SELECT b FROM t", "SELECT a FROM t; ALTER USER u IDENTIFIED BY ? REPLACE ?; SELECT b FROM t"},
		{"oracle", "SELECT 1; CONNECT u/pw@d", "SELECT ?; CONNECT u / ? @d"},
		{"oracle", "CONNECT u/pw@d", "CONNECT u / ? @d"},
		{"sqlite", `PRAGMA key = "pw"`, "PRAGMA KEY = ?"},
		{"sqlite", `PRAGMA main.rekey("pw")`, "PRAGMA main.rekey(?)"},
		{"sqlite", "PRAGMA key = pw", "PRAGMA KEY = ?"},
		{"sqlite", `SELECT "a" FROM t WHERE key = "b"`, "SELECT a FROM t WHERE KEY = b"},
	} {
		got, err := gosqlx.Normalize(tt[1], gosqlx.WithDialect(tt[0]))
		if err != nil || got != tt[2] {
			t.Errorf("Normalize(%q) = %q, %v; want %q", tt[1], got, err, tt[2])
		}
	}
}

// Normalize is what callers log instead of the SQL. Oracle writes a password
// as a name, which it kept.
func TestNormalizeRedactsOraclePasswords(t *testing.T) {
	for sql, want := range map[string]string{
		"CREATE USER u IDENTIFIED BY S3cretPw":                                 "CREATE USER u IDENTIFIED BY ?",
		`ALTER USER u IDENTIFIED BY "S3cretPw" REPLACE "Old" ACCOUNT LOCK`:     "ALTER USER u IDENTIFIED BY ? REPLACE ? ACCOUNT LOCK",
		"CREATE DATABASE LINK l CONNECT TO u IDENTIFIED BY S3cretPw USING 'x'": "CREATE DATABASE LINK l CONNECT TO u IDENTIFIED BY ? USING ?",
		"CREATE USER u IDENTIFIED BY VALUES 'S:1'":                             "CREATE USER u IDENTIFIED BY VALUES ?",
		"SET ROLE r IDENTIFIED BY a; CREATE OR REPLACE VIEW v AS SELECT b":     "SET ROLE r IDENTIFIED BY ?; CREATE OR REPLACE VIEW v AS SELECT b",
	} {
		got, err := gosqlx.Normalize(sql, gosqlx.WithDialect("oracle"))
		if err != nil || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", sql, got, err, want)
		}
		if again, err := gosqlx.Normalize(got, gosqlx.WithDialect("oracle")); err != nil || again != got {
			t.Errorf("Normalize(%q) = %q, %v; want it unchanged", got, again, err)
		}
	}
}
