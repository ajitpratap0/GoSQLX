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

// Modulo spellings per engine (#1051), checked on PostgreSQL 17, MySQL 8.4,
// MariaDB 11, SQL Server, Oracle 23ai, ClickHouse and SQLite 3.54, and in the
// BigQuery reference:
//
//	%          every engine except Oracle (ORA-00911) and BigQuery
//	MOD(a, b)  every engine except SQL Server (error 195)
//	modulo     ClickHouse only, and only in lower case
//
// All of them give the result the sign of the dividend (-7 % 3 = -1,
// 7 % -3 = 1, -7.5 % 2 = -1.5), so a spelling change keeps the value.

var moduloSources = []keywords.SQLDialect{
	keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
	keywords.DialectOracle, keywords.DialectSQLite, keywords.DialectSnowflake, keywords.DialectClickHouse,
	keywords.DialectRedshift, keywords.DialectBigQuery,
}

type moduloCase struct{ in, want string }

func checkModulo(t *testing.T, from, to keywords.SQLDialect, cases []moduloCase) {
	t.Helper()
	for _, tc := range cases {
		out, err := Transpile(tc.in, from, to)
		if err != nil || out != tc.want {
			t.Errorf("%s -> %s %q = %q, %v; want %q", from, to, tc.in, out, err, tc.want)
		}
	}
}

// SQL Server has no MOD function: MOD(a, b) becomes a % b, with operands
// grouped, and the % grouped inside another operator, so it keeps its
// operands and its place in the expression (-(a % b) differs from -a % b
// for ~ and is clearer for -).
func TestTranspileModFunctionToSQLServer(t *testing.T) {
	cases := []moduloCase{
		{"SELECT MOD(a, 3) FROM t", "SELECT a % 3 FROM t"},
		{"SELECT mod(a, b) FROM t WHERE MOD(id, 2) = 0", "SELECT a % b FROM t WHERE (id % 2) = 0"},
		{"SELECT MOD(a + 1, b - 2) FROM t", "SELECT (a + 1) % (b - 2) FROM t"},
		{"SELECT MOD(a * 2, b * 3) FROM t", "SELECT a * 2 % (b * 3) FROM t"},
		{"SELECT 2 * MOD(a, b), MOD(a, b) * 2, 1 + MOD(a, b) FROM t", "SELECT 2 * (a % b), (a % b) * 2, 1 + (a % b) FROM t"},
		{"SELECT MOD(MOD(a, b), c), MOD(a, MOD(b, c)) FROM t", "SELECT a % b % c, a % (b % c) FROM t"},
		{"SELECT -MOD(a, b), ~MOD(a, b) FROM t", "SELECT -(a % b), ~(a % b) FROM t"},
		{"SELECT MOD(-7, 3), MOD(7, -3) FROM t", "SELECT -7 % 3, 7 % -3 FROM t"},
	}
	for _, from := range moduloSources {
		checkModulo(t, from, keywords.DialectSQLServer, cases)
	}
	// Targets with a MOD function keep it; SQL Server to SQL Server is
	// plain reformatting.
	for _, to := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSnowflake, keywords.DialectClickHouse, keywords.DialectSQLite} {
		checkModulo(t, keywords.DialectPostgreSQL, to, []moduloCase{{"SELECT MOD(a, b) FROM t", "SELECT MOD(a, b) FROM t"}})
	}
	checkModulo(t, keywords.DialectSQLServer, keywords.DialectSQLServer, []moduloCase{{"SELECT a % b FROM t", "SELECT a % b FROM t"}})
}

// Oracle's MOD(x, 0) returns x, where every other engine returns NULL or
// fails, so a MOD call from another source gets the NULLIF divisor that %
// gets (TestTranspileModuloToOracle).
func TestTranspileModFunctionToOracle(t *testing.T) {
	cases := []moduloCase{
		{"SELECT MOD(a, 3), MOD(a, b), MOD(a, 0) FROM t", "SELECT MOD(a, 3), MOD(a, NULLIF(b, 0)), MOD(a, NULLIF(0, 0)) FROM t"},
	}
	for _, from := range moduloSources {
		if from == keywords.DialectOracle {
			continue
		}
		checkModulo(t, from, keywords.DialectOracle, cases)
	}
	checkModulo(t, keywords.DialectOracle, keywords.DialectOracle, []moduloCase{{"SELECT MOD(a, b) FROM t", "SELECT MOD(a, b) FROM t"}})
}

// ClickHouse modulo(a, b) is its % operator under another name; no other
// engine has it. ClickHouse rejects MODULO in upper case, so only the lower
// case name is the built-in.
func TestTranspileClickHouseModulo(t *testing.T) {
	ch := keywords.DialectClickHouse
	percent := []moduloCase{
		{"SELECT modulo(a, 3) FROM t", "SELECT a % 3 FROM t"},
		{"SELECT modulo(a + 1, b) * 2, 2 * modulo(a, b) FROM t", "SELECT ((a + 1) % b) * 2, 2 * (a % b) FROM t"},
	}
	for _, to := range []keywords.SQLDialect{
		keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLServer, keywords.DialectSQLite, keywords.DialectSnowflake, keywords.DialectRedshift,
	} {
		checkModulo(t, ch, to, percent)
	}
	checkModulo(t, ch, keywords.DialectOracle, []moduloCase{
		{"SELECT modulo(a, 3), modulo(a, b) FROM t", "SELECT MOD(a, 3), MOD(a, NULLIF(b, 0)) FROM t"},
	})
	checkModulo(t, ch, keywords.DialectBigQuery, []moduloCase{
		{"SELECT modulo(a, 3), modulo(a, b) FROM t", "SELECT MOD(a, 3), MOD(a, b) FROM t"},
	})
	checkModulo(t, ch, ch, []moduloCase{{"SELECT modulo(a, b) FROM t", "SELECT modulo(a, b) FROM t"}})
	// Not the built-in: an upper-case MODULO, and modulo from other sources.
	checkModulo(t, ch, keywords.DialectPostgreSQL, []moduloCase{{"SELECT MODULO(a, b) FROM t", "SELECT MODULO(a, b) FROM t"}})
	checkModulo(t, keywords.DialectPostgreSQL, keywords.DialectMySQL, []moduloCase{{"SELECT modulo(a, b) FROM t", "SELECT modulo(a, b) FROM t"}})
}

// BigQuery has no % operator, only MOD(X, Y), which fails on a zero divisor
// as PostgreSQL, SQL Server and ClickHouse do; the divisor is kept.
func TestTranspileModuloToBigQuery(t *testing.T) {
	bq := keywords.DialectBigQuery
	cases := []moduloCase{
		{"SELECT a % 3, a % b FROM t", "SELECT MOD(a, 3), MOD(a, b) FROM t"},
		{"SELECT a % 3 * 2 + 1 FROM t WHERE a % 2 = 0", "SELECT MOD(a, 3) * 2 + 1 FROM t WHERE MOD(a, 2) = 0"},
		{"SELECT (a + b) % c, a % b % 4 FROM t", "SELECT MOD((a + b), c), MOD(MOD(a, b), 4) FROM t"},
	}
	for _, from := range []keywords.SQLDialect{
		keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLServer, keywords.DialectSnowflake, keywords.DialectClickHouse, keywords.DialectRedshift,
		keywords.DialectSQLite,
	} {
		checkModulo(t, from, bq, cases)
	}
	for _, from := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectClickHouse} {
		checkModulo(t, from, bq, []moduloCase{{"SELECT a MOD 3 FROM t", "SELECT MOD(a, 3) FROM t"}})
	}
	checkModulo(t, keywords.DialectPostgreSQL, bq, []moduloCase{{"SELECT MOD(a, b) FROM t", "SELECT MOD(a, b) FROM t"}})
}

// The source prefilter must not skip any modulo rewrite.
func TestModuloTargetsPrefilterEquivalent(t *testing.T) {
	dialects := append(prefilterDialects(), keywords.DialectBigQuery, keywords.DialectRedshift)
	for _, sql := range []string{
		"SELECT MOD(a, b) FROM t", "SELECT 2 * mod(a + 1, b) FROM t", "SELECT modulo(a, b) FROM t",
		"SELECT a % b FROM t", "SELECT a MOD b FROM t",
	} {
		for _, from := range dialects {
			for _, to := range dialects {
				checkPrefilterEquivalent(t, sql, from, to)
			}
		}
	}
}

// The MySQL, MariaDB and ClickHouse MOD operator is % at the same
// precedence; the other engines reject it (PostgreSQL, SQL Server and SQLite
// fail with a syntax error), so it becomes %, or MOD(x, n) for Oracle and
// BigQuery.
func TestTranspileModOperatorToPercent(t *testing.T) {
	cases := []moduloCase{
		{"SELECT a MOD b, -7 MOD 3 FROM t", "SELECT a % b, -7 % 3 FROM t"},
		{"SELECT 2 * a MOD 3, a MOD 3 * 2, a MOD (b + 1) FROM t", "SELECT 2 * a % 3, a % 3 * 2, a % (b + 1) FROM t"},
	}
	for _, from := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectClickHouse} {
		for _, to := range []keywords.SQLDialect{
			keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectSQLServer, keywords.DialectSQLite,
			keywords.DialectSnowflake, keywords.DialectRedshift,
		} {
			checkModulo(t, from, to, cases)
		}
		for _, to := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectClickHouse} {
			checkModulo(t, from, to, []moduloCase{{"SELECT a MOD b FROM t", "SELECT a MOD b FROM t"}})
		}
	}
}
