// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func bindingOutput(t *testing.T, from, to keywords.SQLDialect, sql, want string) {
	t.Helper()
	out, err := Transpile(sql, from, to)
	if err != nil || out != want {
		t.Errorf("%s to %s: %s, got %q (%v), want %q", from, to, sql, out, err, want)
	}
}

func bindingRefusal(t *testing.T, from keywords.SQLDialect, sql, name string) {
	t.Helper()
	for _, to := range []keywords.SQLDialect{dPostgres, dBigQuery, dRedshift} {
		out, err := Transpile(sql, from, to)
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s to %s: %s, expected refusal naming %q, got %q (%v)", from, to, sql, name, out, err)
		}
	}
}

func TestOperatorBindingSelectEquals(t *testing.T) {
	bindingOutput(t, dSQLServer, dPostgres, "SELECT n = a FROM t", "SELECT a AS n FROM t")
	bindingOutput(t, dSQLServer, dPostgres, "SELECT DISTINCT TOP 2 n = a FROM t", "SELECT DISTINCT a AS n FROM t LIMIT 2")
	bindingOutput(t, dSQLServer, dSQLServer, "SELECT n = a FROM t", "SELECT n = a FROM t")
	bindingRefusal(t, dSQLServer, "SELECT @p = a FROM t", "SELECT variable assignment")
}

func TestOperatorBindingArithmetic(t *testing.T) {
	bindingOutput(t, dSQLite, dPostgres, "SELECT 1+2||3, 1*2->>3", "SELECT 1 + (2 || 3), 1 * (2 ->> 3)")
	bindingOutput(t, dSQLite, dMySQL, "SELECT 1|2&4, 5 & 3 << 1", "SELECT (1 | 2) & 4, (5 & 3) << 1")
	bindingOutput(t, dPostgres, dSQLite, "SELECT 1+2||3, 1*2->>3", "SELECT (1 + 2) || 3, (1 * 2) ->> 3")
	bindingOutput(t, dOracle, dPostgres, "SELECT 1||2-3 FROM dual", "SELECT (1 || 2) - 3")
	bindingOutput(t, dPostgres, dOracle, "SELECT 1||2-3 FROM dual", "SELECT 1 || (2 - 3) FROM dual")
}

func TestOperatorBindingOracle(t *testing.T) {
	for _, tail := range []string{"NOT NULL", "DEFAULT 0", "INVISIBLE"} {
		bindingRefusal(t, dOracle, "ALTER TABLE t MODIFY c "+tail, "column without a data type")
	}
	for _, word := range []string{"OLD", "NEW"} {
		bindingRefusal(t, dOracle, "UPDATE t SET c = 2 RETURNING "+word+" c INTO :v", "RETURNING "+word)
	}
	bindingRefusal(t, dOracle, "SELECT * FROM t SUBPARTITION (p)", "SUBPARTITION")
}

func TestOperatorBindingPostfix(t *testing.T) {
	const sql = `SELECT ts AT TIME ZONE tz COLLATE "C" FROM t`
	bindingOutput(t, dPostgres, dSnowflake, sql, `SELECT ts AT TIME ZONE (tz COLLATE "C") FROM t`)
	bindingOutput(t, dSnowflake, dPostgres, sql, `SELECT (ts AT TIME ZONE tz) COLLATE "C" FROM t`)
	bindingRefusal(t, dSnowflake, "SELECT -v:k::NUMBER FROM t", "Snowflake : path")
}

func TestOperatorBindingTuple(t *testing.T) {
	bindingRefusal(t, dClickHouse, "SELECT p.1.2 FROM t", "tuple field .1")
	bindingRefusal(t, dClickHouse, "SELECT a[1].1 FROM t", "tuple field .1")
}

func TestOperatorBindingIndex(t *testing.T) {
	const sql = "CREATE INDEX i ON t (email(4))"
	for _, d := range []keywords.SQLDialect{dMySQL, dMariaDB} {
		bindingRefusal(t, d, sql, "index column prefix length")
	}
	bindingOutput(t, dMySQL, dMariaDB, sql, sql)
	bindingOutput(t, dMariaDB, dMySQL, sql, sql)
}
