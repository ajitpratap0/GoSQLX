// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestVendorFormsTranslated(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dSnowflake, dPostgres, "SELECT YEAROFWEEKISO(d), YEAR('2026-01-15 10:20:30') FROM t", "SELECT EXTRACT(ISOYEAR FROM d), EXTRACT(YEAR FROM TIMESTAMP '2026-01-15 10:20:30') FROM t"},
		{dSnowflake, dBigQuery, "SELECT YEAROFWEEKISO(d) FROM t", "SELECT EXTRACT(ISOYEAR FROM d) FROM t"},
		{dSnowflake, dOracle, "SELECT YEAROFWEEKISO(d) FROM t", "SELECT TO_NUMBER(TO_CHAR(d, 'IYYY')) FROM t"},
		{dPostgres, dSnowflake, "SELECT EXTRACT(ISOYEAR FROM d) FROM t", "SELECT YEAROFWEEKISO(d) FROM t"},
		{dMySQL, dClickHouse, "SELECT YEAR('2026-01-15 10:20:30') FROM t", "SELECT YEAR(toDateTime('2026-01-15 10:20:30')) FROM t"},
		{dMySQL, dSQLServer, "SELECT YEAR('2026-01-15') FROM t", "SELECT YEAR('2026-01-15') FROM t"},
		{dSQLServer, dOracle, "SELECT JSON_OBJECT('a': 1 NULL ON NULL) FROM t", "SELECT JSON_OBJECT('a': 1 NULL ON NULL) FROM t"},
		{dPostgres, dMySQL, "CREATE TABLE t (a TEXT DEFAULT lower('X'), b JSON DEFAULT ('{}'), c TEXT DEFAULT NULL)", "CREATE TABLE t (a TEXT DEFAULT (lower('X')), b JSON DEFAULT ('{}'), c TEXT DEFAULT NULL)"},
		{dMySQL, dMariaDB, "CREATE TABLE t (a INT) PARTITION BY RANGE (a) (PARTITION p0 VALUES LESS THAN (5) ENGINE = InnoDB)", "CREATE TABLE t (a INT) PARTITION BY RANGE (a) (PARTITION p0 VALUES LESS THAN (5) ENGINE = InnoDB)"},
	} {
		wantTranspiled(t, tc.sql, tc.from, tc.to, tc.want)
	}
}

func TestVendorFormsRefused(t *testing.T) {
	for _, tc := range []struct {
		from, to       keywords.SQLDialect
		sql, construct string
	}{
		{dSnowflake, dSQLite, "SELECT YEAROFWEEKISO(d) FROM t", "YEAROFWEEKISO()"},
		{dMySQL, dOracle, "SELECT WEEKDAY(RAND()) FROM t", "WEEKDAY()"},
		{dMySQL, dOracle, "CREATE TABLE t (a INT) PARTITION BY RANGE (a) (PARTITION p0 VALUES LESS THAN (5) ENGINE = InnoDB)", "PARTITION ENGINE"},
		{dPostgres, dMySQL, "SELECT JSON_OBJECT('a' VALUE 1 NULL ON NULL) FROM t", "JSON_OBJECT constructor options"},
		{dPostgres, dMySQL, "UPDATE t SET a = 1 RETURNING WITH (OLD AS o) o.a", "RETURNING WITH"},
		{dPostgres, dMySQL, "INSERT INTO t VALUES (1) RETURNING WITH (NEW AS n) n.a", "RETURNING WITH"},
		{dPostgres, dMySQL, "UPDATE t SET c.x = 1", "composite field assignment target"},
		{dPostgres, dMySQL, "UPDATE t SET c[1].x = 1", "composite field assignment target"},
		{dSnowflake, dPostgres, "CREATE VIEW v COPY GRANTS AS SELECT 1", "Snowflake view COPY GRANTS"},
		{dOracle, dMySQL, "SELECT JSON_OBJECT(*) FROM t", "JSON_OBJECT(*)"},
	} {
		got, err := Transpile(tc.sql, tc.from, tc.to)
		var one *UnsupportedConstructError
		var all *UnsupportedConstructsError
		var found []string
		if errors.As(err, &all) {
			for _, u := range all.Errors {
				found = append(found, u.Construct)
			}
		} else if errors.As(err, &one) {
			found = append(found, one.Construct)
		}
		if got != "" || !slices.Contains(found, tc.construct) {
			t.Errorf("%s to %s for %q got %q, %v, want a refusal of %q", tc.from, tc.to, tc.sql, got, err, tc.construct)
		}
	}
}
