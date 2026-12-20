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
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Oracle has no % operator (ORA-00911), so the modulo operator becomes
// MOD(x, n) for an Oracle target (#1051). MOD and every source's % share the
// sign rule (the result has the dividend's sign); a zero divisor gives
// NULLIF(n, 0) so MOD returns NULL instead of x, and SQLite's integer
// conversion of both operands is kept with TRUNC.
func TestTranspileModuloToOracle(t *testing.T) {
	or := keywords.DialectOracle
	common := []struct{ in, want string }{
		{"SELECT a % 3 FROM t", "SELECT MOD(a, 3) FROM t"},
		{"SELECT a % b FROM t", "SELECT MOD(a, NULLIF(b, 0)) FROM t"},
		{"SELECT a % 0 FROM t", "SELECT MOD(a, NULLIF(0, 0)) FROM t"},
		{"SELECT a % 3 * 2 + 1 FROM t WHERE a % 2 = 0", "SELECT MOD(a, 3) * 2 + 1 FROM t WHERE MOD(a, 2) = 0"},
		{"SELECT (a + b) % c FROM t", "SELECT MOD((a + b), NULLIF(c, 0)) FROM t"},
		{"SELECT a % b % 4 FROM t", "SELECT MOD(MOD(a, NULLIF(b, 0)), 4) FROM t"},
		{"SELECT 7.5 % 2 FROM t", "SELECT MOD(7.5, 2) FROM t"},
		{"SELECT a % 2.5 FROM t", "SELECT MOD(a, NULLIF(2.5, 0)) FROM t"},
	}
	sources := []keywords.SQLDialect{
		keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLServer, keywords.DialectSnowflake, keywords.DialectClickHouse,
		keywords.DialectRedshift, keywords.DialectBigQuery,
	}
	for _, from := range sources {
		for _, tc := range common {
			out, err := Transpile(tc.in, from, or)
			if err != nil || out != tc.want {
				t.Errorf("%s -> oracle %q = %q, %v; want %q", from, tc.in, out, err, tc.want)
			}
		}
	}
	// SQLite converts both operands of % to INTEGER (7.5 % 2 = 1.0); TRUNC
	// does the same in Oracle, and a divisor that truncates to 0 gives NULL.
	sqlite := []struct{ in, want string }{
		{"SELECT a % 3 FROM t", "SELECT MOD(TRUNC(a), 3) FROM t"},
		{"SELECT a % b FROM t", "SELECT MOD(TRUNC(a), NULLIF(TRUNC(b), 0)) FROM t"},
		{"SELECT 7 % 2 FROM t", "SELECT MOD(7, 2) FROM t"},
		{"SELECT 7.5 % 0.5 FROM t", "SELECT MOD(TRUNC(7.5), NULLIF(TRUNC(0.5), 0)) FROM t"},
	}
	for _, tc := range sqlite {
		out, err := Transpile(tc.in, keywords.DialectSQLite, or)
		if err != nil || out != tc.want {
			t.Errorf("sqlite -> oracle %q = %q, %v; want %q", tc.in, out, err, tc.want)
		}
	}
	// The MySQL, MariaDB and ClickHouse MOD operator is the same operator.
	for _, from := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectClickHouse} {
		out, err := Transpile("SELECT a MOD 3, a MOD b FROM t", from, or)
		if want := "SELECT MOD(a, 3), MOD(a, NULLIF(b, 0)) FROM t"; err != nil || out != want {
			t.Errorf("%s -> oracle MOD operator = %q, %v; want %q", from, out, err, want)
		}
	}
	// Other targets keep %; Oracle to Oracle is plain reformatting.
	if out, err := Transpile("SELECT a % b FROM t", keywords.DialectMySQL, keywords.DialectPostgreSQL); err != nil || out != "SELECT a % b FROM t" {
		t.Errorf("mysql -> postgresql = %q, %v", out, err)
	}
	if out, err := Transpile("SELECT a % b FROM t", or, or); err != nil || out != "SELECT a % b FROM t" {
		t.Errorf("oracle -> oracle = %q, %v", out, err)
	}
}

// The source prefilter must not skip the modulo rewrite: '%' and the MOD
// keyword select the operator walk for an Oracle target.
func TestModuloPrefilterEquivalent(t *testing.T) {
	for _, sql := range []string{"SELECT a % b FROM t", "SELECT a MOD b FROM t", "SELECT a mod 3 FROM t WHERE b LIKE 'x%'"} {
		for _, from := range prefilterDialects() {
			for _, to := range prefilterDialects() {
				checkPrefilterEquivalent(t, sql, from, to)
			}
		}
	}
}
