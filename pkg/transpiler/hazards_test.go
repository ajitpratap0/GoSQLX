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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

const (
	my  = keywords.DialectMySQL
	mar = keywords.DialectMariaDB
	pg  = keywords.DialectPostgreSQL
	sl  = keywords.DialectSQLite
	ms  = keywords.DialectSQLServer
	ora = keywords.DialectOracle
	sf  = keywords.DialectSnowflake
	ch  = keywords.DialectClickHouse
	gen = keywords.DialectGeneric
)

// TestTranspileTranslatesSemanticHazards pins the constructs whose meaning
// differs between dialects and that have an exact equivalent: they are
// translated, never passed through.
func TestTranspileTranslatesSemanticHazards(t *testing.T) {
	cases := []struct {
		name     string
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{"mysql double quotes are a string", `SELECT * FROM users WHERE name = "Bob"`, my, pg, `SELECT * FROM users WHERE name = 'Bob'`},
		{"mariadb double quotes are a string", `SELECT * FROM users WHERE name = "bob"`, mar, pg, `SELECT * FROM users WHERE name = 'bob'`},
		{"mysql double quoted string to sqlserver", `SELECT * FROM users WHERE name = "Bob"`, my, ms, `SELECT * FROM users WHERE name = 'Bob'`},
		{"mysql double quoted string with quote", `SELECT "it's"`, my, pg, `SELECT 'it''s'`},
		{"mysql backticks stay names", "SELECT `a` FROM `t`", my, pg, `SELECT a FROM t`},
		{"sqlserver plus concatenates to postgres", `SELECT 'a' + 'b' AS s`, ms, pg, `SELECT 'a' || 'b' AS s`},
		{"sqlserver plus N string to mysql", `SELECT N'a' + b`, ms, my, `SELECT CONCAT(N'a', b)`},
		{"sqlserver plus chain to oracle", `SELECT a + ' ' + b FROM t`, ms, ora, `SELECT a || ' ' || b FROM t`},
		{"sqlserver numeric plus stays", `SELECT a + 1 FROM t`, ms, my, `SELECT a + 1 FROM t`},
		{"sqlserver isnull", `SELECT ISNULL(a, 0) FROM t`, ms, pg, `SELECT COALESCE(a, 0) FROM t`},
		{"oracle nvl", `SELECT NVL(a, 0) FROM t`, ora, pg, `SELECT COALESCE(a, 0) FROM t`},
		{"oracle nvl to snowflake is native", `SELECT NVL(a, 0) FROM t`, ora, sf, `SELECT NVL(a, 0) FROM t`},
		{"array to clickhouse", `SELECT ARRAY[1, 2]`, pg, ch, `SELECT [1, 2]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Transpile(tc.sql, tc.from, tc.to)
			if err != nil {
				t.Fatalf("Transpile(%q) error: %v", tc.sql, err)
			}
			if got != tc.want {
				t.Errorf("Transpile(%q)\n got: %s\nwant: %s", tc.sql, got, tc.want)
			}
		})
	}
}

// TestTranspileFailsClosed pins the inputs that now error instead of emitting
// SQL the target rejects or reads differently.
func TestTranspileFailsClosed(t *testing.T) {
	cases := []struct {
		name     string
		sql      string
		from, to keywords.SQLDialect
		want     string // substring of the construct name
	}{
		{"clickhouse FINAL", `SELECT user_id FROM events FINAL LIMIT 3`, ch, pg, "FINAL"},
		{"clickhouse PREWHERE", `SELECT a FROM t PREWHERE b = 1`, ch, my, "PREWHERE"},
		{"clickhouse SAMPLE", `SELECT a FROM t SAMPLE 0.1`, ch, pg, "SAMPLE"},
		{"clickhouse LIMIT BY", `SELECT a FROM t ORDER BY a LIMIT 1 BY a`, ch, pg, "LIMIT"},
		{"clickhouse ARRAY JOIN", `SELECT a FROM t ARRAY JOIN arr AS a`, ch, pg, "ARRAY JOIN"},
		{"clickhouse SETTINGS", `SELECT a FROM t SETTINGS max_threads = 1`, ch, pg, "SETTINGS"},
		{"on duplicate key", `INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a = 2`, my, pg, "ON DUPLICATE KEY"},
		{"mysql engine", `CREATE TABLE t (a INT) ENGINE=InnoDB`, my, pg, "table option"},
		{"mysql unsigned", `CREATE TABLE t (a INT UNSIGNED)`, my, pg, "UNSIGNED"},
		{"mysql cast unsigned", `SELECT CAST(a AS UNSIGNED)`, my, pg, "UNSIGNED"},
		{"mariadb delete order limit", `DELETE FROM t ORDER BY a LIMIT 2`, mar, pg, "ORDER BY / LIMIT"},
		{"mariadb replace", `REPLACE INTO t VALUES (1)`, mar, pg, "REPLACE"},
		{"mariadb insert ignore", `INSERT IGNORE INTO t VALUES (1)`, mar, pg, "IGNORE"},
		{"mariadb returning to mysql", `INSERT INTO t VALUES (1) RETURNING id`, mar, my, "RETURNING"},
		{"mariadb returning to sqlserver", `INSERT INTO t VALUES (1) RETURNING id`, mar, ms, "RETURNING"},
		{"mariadb system_time", `SELECT * FROM t FOR SYSTEM_TIME AS OF '2020-01-01'`, mar, pg, "SYSTEM_TIME"},
		{"mariadb sequence", `CREATE SEQUENCE s`, mar, my, "sequence"},
		{"sequence to sqlite", `CREATE SEQUENCE s`, pg, sl, "sequence"},
		{"generic sequence to mysql", `CREATE SEQUENCE s`, gen, my, "sequence"},
		{"oracle decode", `SELECT DECODE(a, 1, 'x', 'y') FROM t`, ora, pg, "DECODE"},
		{"oracle sysdate", `SELECT SYSDATE FROM t`, ora, pg, "SYSDATE"},
		{"sqlserver getdate", `SELECT GETDATE()`, ms, pg, "GETDATE"},
		{"oracle rownum", `SELECT * FROM t WHERE ROWNUM <= 5`, ora, pg, "ROWNUM"},
		{"oracle outer join", `SELECT * FROM a, b WHERE a.x = b.x(+)`, ora, pg, "(+)"},
		{"oracle connect by", `SELECT id FROM t CONNECT BY PRIOR id = pid`, ora, pg, "CONNECT BY"},
		{"oracle bind", `SELECT * FROM t WHERE id = :id`, ora, pg, "placeholder"},
		{"sqlserver table hint", `SELECT a FROM t WITH (NOLOCK)`, ms, my, "table hint"},
		{"sqlserver dateadd", `SELECT DATEADD(day, 1, d) FROM t`, ms, pg, "DATEADD"},
		{"pg concat to sqlserver", `SELECT a || b FROM t`, pg, ms, "||"},
		{"pg array to sqlserver", `SELECT ARRAY[1, 2]`, pg, ms, "ARRAY"},
		{"pg array to mysql", `SELECT ARRAY[1, 2]`, pg, my, "ARRAY"},
		{"pg ilike to sqlserver", `SELECT a FROM t WHERE n ILIKE 'x%'`, pg, ms, "ILIKE"},
		{"pg on conflict to mysql", `INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO NOTHING`, pg, my, "ON CONFLICT"},
		{"pg distinct on to mysql", `SELECT DISTINCT ON (a) a, b FROM t`, pg, my, "DISTINCT ON"},
		{"pg returning to oracle needs into", `INSERT INTO t (a) VALUES (1) RETURNING a`, pg, ora, "RETURNING"},
		{"pg for update to sqlserver", `SELECT a FROM t FOR UPDATE`, pg, ms, "locking"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Transpile(tc.sql, tc.from, tc.to)
			if err == nil {
				t.Fatalf("Transpile(%q, %s->%s) = %q, want error naming %q", tc.sql, tc.from, tc.to, got, tc.want)
			}
			var uc *UnsupportedConstructError
			if !errors.As(err, &uc) {
				t.Fatalf("error %v is not an *UnsupportedConstructError", err)
			}
			if uc.Target != tc.to {
				t.Errorf("Target = %q, want %q", uc.Target, tc.to)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Errorf("error %q does not name %q", err, tc.want)
			}
			if got != "" {
				t.Errorf("result = %q, want empty on error", got)
			}
		})
	}
}

// TestTranspileSameDialectNeverFails keeps from == to a plain reformat.
func TestTranspileSameDialectNeverFails(t *testing.T) {
	for _, tc := range []struct {
		sql string
		d   keywords.SQLDialect
	}{
		{`SELECT user_id FROM events FINAL LIMIT 3`, ch},
		{`INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a = 2`, my},
		{`SELECT 'a' + 'b'`, ms},
		{`SELECT * FROM t WHERE ROWNUM <= 5`, ora},
	} {
		if _, err := Transpile(tc.sql, tc.d, tc.d); err != nil {
			t.Errorf("Transpile(%q, %s, %s) error: %v", tc.sql, tc.d, tc.d, err)
		}
	}
}

// TestTranspileSupportedPairsStillWork guards the constructs each target does
// accept: the tables must not refuse what the target can run.
func TestTranspileSupportedPairsStillWork(t *testing.T) {
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{`INSERT INTO t (a) VALUES (1) ON DUPLICATE KEY UPDATE a = 2`, my, mar},
		{`SELECT a FROM t FINAL`, ch, ch},
		{`INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO NOTHING`, pg, sl},
		{`SELECT a FROM t WITH (NOLOCK)`, ms, ms},
		{`CREATE SEQUENCE s`, pg, ora},
		{`SELECT a || b FROM t`, pg, sl},
		{`INSERT INTO t (a) VALUES (1) RETURNING a`, pg, sl},
	}
	for _, tc := range cases {
		if _, err := Transpile(tc.sql, tc.from, tc.to); err != nil {
			t.Errorf("Transpile(%q, %s -> %s) error: %v", tc.sql, tc.from, tc.to, err)
		}
	}
}

// TestUnsupportedConstructPosition checks the error carries the position of
// the construct, not just its name.
func TestUnsupportedConstructPosition(t *testing.T) {
	_, err := Transpile("SELECT 1;\nSELECT user_id FROM events FINAL", ch, pg)
	var uc *UnsupportedConstructError
	if !errors.As(err, &uc) {
		t.Fatalf("want *UnsupportedConstructError, got %v", err)
	}
	if uc.Pos.Line != 2 {
		t.Errorf("Pos.Line = %d, want 2 (error: %v)", uc.Pos.Line, err)
	}
}

// TestVerifyTargetCatchAll covers the final re-parse: output the target
// parser rejects is an error that names the rejected text.
func TestVerifyTargetCatchAll(t *testing.T) {
	err := verifyTarget("SELECT a FROM t WHERE b ILIKE 'x'", ms)
	var uc *UnsupportedConstructError
	if !errors.As(err, &uc) || !uc.Output || uc.Target != ms {
		t.Fatalf("verifyTarget error = %v, want an Output *UnsupportedConstructError for sqlserver", err)
	}
	if err := verifyTarget("SELECT a FROM t", ms); err != nil {
		t.Errorf("valid output rejected: %v", err)
	}
}
