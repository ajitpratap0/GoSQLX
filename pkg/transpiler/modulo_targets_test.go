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

// Modulo spellings per engine (#1051), checked on PostgreSQL 17, MySQL 8.4,
// MariaDB 11, SQL Server, Oracle 23ai, ClickHouse and SQLite 3.54, and in the
// BigQuery reference:
//
//	%          every engine except Oracle (ORA-00911) and BigQuery
//	MOD(a, b)  every engine except SQL Server (error 195)
//	modulo     ClickHouse only, and only in lower case
//
// All of them give the result the sign of the dividend (-7 % 3 = -1,
// 7 % -3 = 1, -7.5 % 2 = -1.5), so a spelling change keeps the value, except
// for SQLite's integer conversion of % operands and Oracle's MOD(x, 0) = x,
// which are written out (TestTranspileSQLiteModuloOperands and
// TestTranspileOracleModZeroDivisor), and ClickHouse Decimal % Int, which
// works on the scaled value and needs column types to translate.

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
		if from == keywords.DialectOracle {
			continue // a divisor that may be zero is guarded
		}
		checkModulo(t, from, keywords.DialectSQLServer, cases)
	}
	checkModulo(t, keywords.DialectOracle, keywords.DialectSQLServer, []moduloCase{
		{"SELECT MOD(a, 3), 2 * MOD(a + 1, -3), MOD(-7, 3), MOD(7, -3) FROM t", "SELECT a % 3, 2 * ((a + 1) % -3), -7 % 3, 7 % -3 FROM t"},
	})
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

// SQLite's % converts both operands to INTEGER, truncating toward zero
// (-7.5 % 2 = -1.0, 7.9 % -2 = 1.0); the other engines keep the fraction
// (-1.5). The result is an INTEGER for integer operands and a REAL otherwise
// (7 % 4 / 2 = 1, 7.5 % 2 / 2 = 0.5), so each target gets a truncation that
// keeps the operand's type; integer literals, NULL and a nested % need none.
// Checked against SQLite 3.54 on PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL
// Server, Oracle 23ai and ClickHouse with REAL/float, DECIMAL and integer
// columns, 2^53 + 1 included.
func TestTranspileSQLiteModuloOperands(t *testing.T) {
	sqlite := keywords.DialectSQLite
	pg := []moduloCase{
		{"SELECT a % b, a % 3, -7 % 2, (7) % 2, NULL % 2 FROM t", "SELECT (a - a % 1) % (b - b % 1), (a - a % 1) % 3, -7 % 2, (7) % 2, NULL % 2 FROM t"},
		{"SELECT (a % b) % 2, 7.5 % 2, (a + 1) % ABS(b) FROM t", "SELECT ((a - a % 1) % (b - b % 1)) % 2, (7.5 - 7.5 % 1) % 2, ((a + 1) - (a + 1) % 1) % (ABS(b) - ABS(b) % 1) FROM t"},
	}
	checkModulo(t, sqlite, keywords.DialectPostgreSQL, pg)
	checkModulo(t, sqlite, keywords.DialectGeneric, pg)
	for _, to := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		checkModulo(t, sqlite, to, []moduloCase{
			{"SELECT a % b, a % 3 * 2 FROM t", "SELECT TRUNCATE(a, 0) % TRUNCATE(b, 0), TRUNCATE(a, 0) % 3 * 2 FROM t"},
		})
	}
	checkModulo(t, sqlite, keywords.DialectSQLServer, []moduloCase{
		{"SELECT a % b, (a + 1) % 2 FROM t", "SELECT ROUND(a, 0, 1) % ROUND(b, 0, 1), ROUND((a + 1), 0, 1) % 2 FROM t"},
	})
	checkModulo(t, sqlite, keywords.DialectClickHouse, []moduloCase{
		{"SELECT a % b FROM t", "SELECT toInt64(a) % toInt64(b) FROM t"},
	})
	for _, to := range []keywords.SQLDialect{keywords.DialectSnowflake, keywords.DialectRedshift} {
		checkModulo(t, sqlite, to, []moduloCase{{"SELECT a % b FROM t", "SELECT TRUNC(a) % TRUNC(b) FROM t"}})
	}
	// BigQuery's TRUNC of INT64 returns FLOAT64, which its MOD rejects; a
	// NUMERIC keeps every INT64 exact.
	checkModulo(t, sqlite, keywords.DialectBigQuery, []moduloCase{
		{"SELECT a % 3, a % b FROM t", "SELECT MOD(TRUNC(CAST(a AS NUMERIC)), 3), MOD(TRUNC(CAST(a AS NUMERIC)), TRUNC(CAST(b AS NUMERIC))) FROM t"},
		{"SELECT a % b % 4 FROM t", "SELECT MOD(TRUNC(CAST(MOD(TRUNC(CAST(a AS NUMERIC)), TRUNC(CAST(b AS NUMERIC))) AS NUMERIC)), 4) FROM t"},
	})
	// SQLite reads the numeric prefix of a text operand ('12abc' % 5 = 2),
	// which no target's conversion does.
	for _, to := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLServer, keywords.DialectOracle} {
		for _, in := range []string{"SELECT '12abc' % 5 FROM t", "SELECT a % '2' FROM t", "SELECT -('7.5') % 2 FROM t"} {
			if out, err := Transpile(in, sqlite, to); !isUnsupported(err) {
				t.Errorf("sqlite -> %s %q = %q, %v; want an UnsupportedConstructError", to, in, out, err)
			}
		}
	}
	// PostgreSQL's truncation writes the operand twice, so an operand that
	// may give a different value each time is refused.
	for _, in := range []string{"SELECT (random() / 3.0) % 2 FROM t", "SELECT a % (SELECT MAX(b) FROM u) FROM t"} {
		if out, err := Transpile(in, sqlite, keywords.DialectPostgreSQL); !isUnsupported(err) {
			t.Errorf("sqlite -> postgresql %q = %q, %v; want an UnsupportedConstructError", in, out, err)
		}
		if _, err := Transpile(in, sqlite, keywords.DialectMySQL); err != nil {
			t.Errorf("sqlite -> mysql %q: %v (TRUNCATE writes the operand once)", in, err)
		}
	}
	// SQLite's mod() function keeps the fraction, as the others do.
	checkModulo(t, sqlite, keywords.DialectPostgreSQL, []moduloCase{{"SELECT mod(a, b) FROM t", "SELECT mod(a, b) FROM t"}})
	checkModulo(t, sqlite, sqlite, []moduloCase{{"SELECT a % b FROM t", "SELECT a % b FROM t"}})
	// Other sources keep their operands.
	checkModulo(t, keywords.DialectPostgreSQL, keywords.DialectSQLite, []moduloCase{{"SELECT a % b FROM t", "SELECT a % b FROM t"}})
}

// Oracle's MOD(x, 0) returns x and MOD(x, NULL) returns NULL; the other
// engines return NULL or fail on a zero divisor (SQL Server error 8134). An
// Oracle MOD whose divisor may be zero becomes CASE WHEN n = 0 THEN x ELSE
// MOD(x, NULLIF(n, 0)) END; the NULLIF keeps ClickHouse, which evaluates the
// ELSE branch of constant operands anyway, from failing. Checked against
// Oracle 23ai on PostgreSQL 17, MySQL 8.4, MariaDB 11, SQL Server,
// ClickHouse and SQLite with zero, NULL, negative and decimal operands.
func TestTranspileOracleModZeroDivisor(t *testing.T) {
	ora := keywords.DialectOracle
	guarded := []moduloCase{
		{"SELECT MOD(a, b) FROM t", "SELECT CASE WHEN b = 0 THEN a ELSE MOD(a, NULLIF(b, 0)) END FROM t"},
		{"SELECT 2 * MOD(a + 1, b - 1) FROM t", "SELECT 2 * CASE WHEN b - 1 = 0 THEN a + 1 ELSE MOD(a + 1, NULLIF(b - 1, 0)) END FROM t"},
		{"SELECT MOD(a, 0) FROM t", "SELECT CASE WHEN 0 = 0 THEN a ELSE MOD(a, NULLIF(0, 0)) END FROM t"},
		// Divisors that cannot be zero are kept.
		{"SELECT MOD(a, 3), MOD(a, -3), MOD(a, NULLIF(b, 0)) FROM t", "SELECT MOD(a, 3), MOD(a, -3), MOD(a, NULLIF(b, 0)) FROM t"},
	}
	for _, to := range []keywords.SQLDialect{
		keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLite, keywords.DialectSnowflake, keywords.DialectClickHouse, keywords.DialectRedshift,
		keywords.DialectBigQuery,
	} {
		checkModulo(t, ora, to, guarded)
	}
	checkModulo(t, ora, keywords.DialectSQLServer, []moduloCase{
		{"SELECT MOD(a, b) FROM t", "SELECT CASE WHEN b = 0 THEN a ELSE a % NULLIF(b, 0) END FROM t"},
		{"SELECT -MOD(a + 1, b * 2) FROM t", "SELECT -CASE WHEN b * 2 = 0 THEN a + 1 ELSE (a + 1) % NULLIF(b * 2, 0) END FROM t"},
		{"SELECT MOD(a, NULLIF(b, 0)) FROM t", "SELECT a % NULLIF(b, 0) FROM t"},
	})
	checkModulo(t, ora, ora, []moduloCase{{"SELECT MOD(a, b) FROM t", "SELECT MOD(a, b) FROM t"}})
	// Other sources keep their MOD.
	checkModulo(t, keywords.DialectPostgreSQL, keywords.DialectMySQL, []moduloCase{{"SELECT MOD(a, b) FROM t", "SELECT MOD(a, b) FROM t"}})
}

// The guarded form writes the dividend and divisor twice; the copies must
// share no node with the originals, or releasing the tree would pool a node
// twice. Operands that may give a different value each time (functions such
// as RANDOM, subqueries) or a guard nested in another (which would double the
// tree at each level) cannot be written twice and are refused.
func TestTranspileOracleModGuardCopiesOperands(t *testing.T) {
	in := "SELECT MOD(CAST(a + ABS(b) AS NUMBER), -(c * 2)) FROM t"
	want := "SELECT CASE WHEN -(c * 2) = 0 THEN CAST(a + ABS(b) AS NUMERIC) ELSE MOD(CAST(a + ABS(b) AS NUMERIC), NULLIF(-(c * 2), 0)) END FROM t"
	for i := 0; i < 50; i++ {
		checkModulo(t, keywords.DialectOracle, keywords.DialectPostgreSQL, []moduloCase{{in, want}})
	}
	for _, in := range []string{
		"SELECT MOD((SELECT MAX(x) FROM u), b) FROM t",
		"SELECT MOD(a, (SELECT COUNT(*) FROM v)) FROM t",
		"SELECT MOD(a, DBMS_RANDOM.VALUE(1, 3)) FROM t",
		"SELECT MOD(MOD(a, b), c) FROM t",
		"SELECT MOD(MOD(MOD(MOD(a, b), c), d), e) FROM t",
	} {
		for _, to := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectSQLServer} {
			if out, err := Transpile(in, keywords.DialectOracle, to); !isUnsupported(err) {
				t.Errorf("oracle -> %s %q = %q, %v; want an UnsupportedConstructError", to, in, out, err)
			}
		}
	}
	// A nested MOD whose divisor cannot be zero is a plain call, safe to copy.
	checkModulo(t, keywords.DialectOracle, keywords.DialectPostgreSQL, []moduloCase{{
		"SELECT MOD(MOD(a, 3), b) FROM t",
		"SELECT CASE WHEN b = 0 THEN MOD(a, 3) ELSE MOD(MOD(a, 3), NULLIF(b, 0)) END FROM t",
	}})
}

// isUnsupported reports whether err is an UnsupportedConstructError.
func isUnsupported(err error) bool {
	var uc *UnsupportedConstructError
	return errors.As(err, &uc)
}
