// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// A nonempty literal makes the empty group the only way to obtain an empty string.
func TestTextAggregatePairs(t *testing.T) {
	type dialect = keywords.SQLDialect
	const (
		str    = "STRING_AGG('x', '|')"
		group  = "GROUP_CONCAT('x' SEPARATOR '|')"
		sqlite = "GROUP_CONCAT('x', '|')"
		list   = "LISTAGG('x', '|')"
		array  = "arrayStringConcat(groupArray('x'), '|')"
	)
	cases := []struct {
		d              dialect
		source, target string
		emptyString    bool
	}{
		{dPostgres, str, str, false},
		{dBigQuery, str, str, false},
		{dMySQL, group, group, false},
		{dMariaDB, group, group, false},
		{dSQLite, sqlite, sqlite, false},
		{dSQLServer, str, str, false},
		{dOracle, list, list, false},
		{dSnowflake, list, list, true},
		{dRedshift, list, list, true},
		{dClickHouse, str, array, false},
	}
	for _, from := range cases {
		for _, to := range cases {
			sql := "SELECT " + from.source + " FROM t"
			want := to.target
			switch {
			case from.d == to.d:
				want = from.source
			case from.emptyString && to.d == dOracle:
				wantRefusal(t, sql, from.d, to.d, "LISTAGG")
				continue
			case from.emptyString && (!to.emptyString || to.d == dRedshift) && to.d != dClickHouse:
				want = "COALESCE(" + want + ", '')"
			case !from.emptyString && to.d == dRedshift:
				want = "CASE WHEN COUNT('x') = 0 THEN NULL ELSE " + want + " END"
			case !from.emptyString && (to.emptyString || to.d == dClickHouse):
				want = "NULLIF(" + want + ", '')"
			}
			wantTranspiled(t, sql, from.d, to.d, "SELECT "+want+" FROM t")
		}
	}
}

func TestTextAggregateForms(t *testing.T) {
	for _, tc := range []struct {
		from, to     keywords.SQLDialect
		source, want string
	}{
		{dMySQL, dPostgres, "GROUP_CONCAT(name ORDER BY name SEPARATOR ', ')", "STRING_AGG(CAST(name AS TEXT), ', ' ORDER BY name NULLS FIRST)"},
		{dMySQL, dMariaDB, "GROUP_CONCAT(DISTINCT status)", "GROUP_CONCAT(DISTINCT status SEPARATOR ',')"},
		{dMariaDB, dSQLite, "GROUP_CONCAT(DISTINCT status)", "GROUP_CONCAT(DISTINCT status)"},
		{dMariaDB, dSQLServer, "GROUP_CONCAT(a SEPARATOR '|')", "STRING_AGG(a, '|')"},
		{dSQLite, dMySQL, "GROUP_CONCAT(name, '|' ORDER BY id)", "GROUP_CONCAT(name ORDER BY id SEPARATOR '|')"},
		{dPostgres, dMariaDB, "string_agg(name, ', ' ORDER BY name)", "GROUP_CONCAT(name ORDER BY CASE WHEN name IS NULL THEN 1 ELSE 0 END, name SEPARATOR ', ')"},
		{dSQLServer, dBigQuery, "STRING_AGG(x, N', ') WITHIN GROUP (ORDER BY x)", "STRING_AGG(x, ', ' ORDER BY x)"},
		{dSQLServer, dPostgres, "STRING_AGG(x, N', ') WITHIN GROUP (ORDER BY x)", "STRING_AGG(CAST(x AS TEXT), ', ' ORDER BY x NULLS FIRST)"},
		{dOracle, dPostgres, "LISTAGG(DISTINCT city, ';') WITHIN GROUP (ORDER BY city)", "STRING_AGG(DISTINCT CAST(city AS TEXT), ';' ORDER BY CAST(city AS TEXT))"},
		{dMySQL, dPostgres, "GROUP_CONCAT(DISTINCT status ORDER BY status DESC)", "ARRAY_TO_STRING(ARRAY_AGG(DISTINCT status ORDER BY status DESC NULLS LAST) FILTER (WHERE status IS NOT NULL), ',')"},
		{dSQLite, dPostgres, "GROUP_CONCAT(CAST(x AS TEXT)), GROUP_CONCAT(LOWER(x)), GROUP_CONCAT('text')", "STRING_AGG(CAST(x AS TEXT), ','), STRING_AGG(LOWER(x), ','), STRING_AGG('text', ',')"},
		{dSQLite, dOracle, "STRING_AGG(x, ';' ORDER BY k)", "LISTAGG(x, ';') WITHIN GROUP (ORDER BY k NULLS FIRST)"},
		{dBigQuery, dPostgres, "STRING_AGG(x)", "STRING_AGG(CAST(x AS TEXT), ',')"},
		{dOracle, dMySQL, "LISTAGG(x)", "GROUP_CONCAT(x SEPARATOR '')"},
		{dSnowflake, dSQLite, "LISTAGG(x)", "COALESCE(GROUP_CONCAT(x, ''), '')"},
		{dRedshift, dPostgres, "LISTAGG(x)", "COALESCE(STRING_AGG(CAST(x AS TEXT), ''), '')"},
		{dOracle, dRedshift, "LISTAGG(x, ',' ON OVERFLOW ERROR) WITHIN GROUP (ORDER BY x)", "CASE WHEN COUNT(x) = 0 THEN NULL ELSE LISTAGG(x, ',') WITHIN GROUP (ORDER BY x) END"},
		{dMySQL, dMariaDB, "GROUP_CONCAT(DISTINCT a, b)", "GROUP_CONCAT(DISTINCT a, b SEPARATOR ',')"},
		{dRedshift, dPostgres, "LISTAGG(x, '|')", "COALESCE(STRING_AGG(NULLIF(CAST(x AS TEXT), ''), '|'), '')"},
		{dOracle, dPostgres, "LISTAGG('', '|')", "STRING_AGG(CAST(NULL AS TEXT), '|')"},
		{dPostgres, dSQLite, "STRING_AGG(x, NULL)", "GROUP_CONCAT(x, NULL)"},
		{dSQLite, dPostgres, "GROUP_CONCAT(x, '|') FILTER (WHERE active)", "STRING_AGG(CAST(x AS TEXT), '|') FILTER (WHERE active)"},
		{dMySQL, dPostgres, "GROUP_CONCAT(42)", "STRING_AGG(CAST(42 AS TEXT), ',')"},
		{dClickHouse, dSQLite, "GROUP_CONCAT(x)", "GROUP_CONCAT(x, '')"},
		{dRedshift, dSQLite, "LISTAGG(x, ',') WITHIN GROUP (ORDER BY x)", "COALESCE(GROUP_CONCAT(NULLIF(x, ''), ',' ORDER BY x NULLS LAST), '')"},
		{dRedshift, dSQLServer, "LISTAGG(x, '|')", "COALESCE(STRING_AGG(CASE WHEN DATALENGTH(x) > 0 THEN x END, '|'), '')"},
		{dRedshift, dMySQL, "LISTAGG(x, '|')", "COALESCE(GROUP_CONCAT(CASE WHEN LENGTH(x) > 0 THEN x END SEPARATOR '|'), '')"},
		{dMySQL, dRedshift, "GROUP_CONCAT(name ORDER BY name SEPARATOR ', ')", "CASE WHEN COUNT(name) = 0 THEN NULL ELSE SUBSTRING(LISTAGG(', ' || name, '') WITHIN GROUP (ORDER BY name NULLS FIRST), 3, 65535) END"},
		{dSQLite, dRedshift, "GROUP_CONCAT(DISTINCT status)", "CASE WHEN COUNT(status) = 0 THEN NULL ELSE REVERSE(SUBSTRING(REVERSE(LISTAGG(DISTINCT status || ',', '')), 2, 65535)) END"},
		{dPostgres, dRedshift, "STRING_AGG(x, '')", "CASE WHEN COUNT(x) = 0 THEN NULL ELSE COALESCE(LISTAGG(x, ''), '') END"},
		{dSnowflake, dRedshift, "LISTAGG(x)", "COALESCE(LISTAGG(x, ''), '')"},
		{dSQLite, dSnowflake, "GROUP_CONCAT('', '|')", "CASE WHEN COUNT('') = 0 THEN NULL ELSE LISTAGG('', '|') END"},
		{dPostgres, dBigQuery, "STRING_AGG(DISTINCT x, ',' ORDER BY x) FILTER (WHERE k > 1)", "STRING_AGG(DISTINCT CASE WHEN k > 1 THEN x END, ',' ORDER BY CASE WHEN k > 1 THEN x END NULLS LAST)"},
		{dMySQL, dSnowflake, "GROUP_CONCAT(x ORDER BY id)", "CASE WHEN COUNT(x) = 0 THEN NULL ELSE LISTAGG(x, ',') WITHIN GROUP (ORDER BY id NULLS FIRST) END"},
		{dPostgres, dClickHouse, "string_agg(DISTINCT x, '|')", "CASE WHEN COUNT(x) = 0 THEN NULL ELSE arrayStringConcat(groupUniqArray(x), '|') END"},
		{dSnowflake, dClickHouse, "LISTAGG(x)", "arrayStringConcat(groupArray(x), '')"},
		{dMySQL, dBigQuery, "GROUP_CONCAT(a, b SEPARATOR '|')", "STRING_AGG(CONCAT(a, b), '|')"},
		{dMariaDB, dPostgres, "GROUP_CONCAT(a, b)", "STRING_AGG((CAST(a AS TEXT) || b), ',')"},
		{dMySQL, dOracle, "GROUP_CONCAT(a, b)", "LISTAGG(CASE WHEN a IS NULL OR b IS NULL THEN NULL ELSE (a || b) END, ',')"},
		{dMySQL, dSQLServer, "GROUP_CONCAT(a, b)", "STRING_AGG((CAST(a AS NVARCHAR(MAX)) + CAST(b AS NVARCHAR(MAX))), ',')"},
		{dPostgres, dBigQuery, "string_agg(x, $1)", "STRING_AGG(x, ?)"},
		{dSQLite, dPostgres, "GROUP_CONCAT(x, NULL), GROUP_CONCAT(x, sep)", "STRING_AGG(CAST(x AS TEXT), NULL), STRING_AGG(CAST(x AS TEXT), sep)"},
		{dPostgres, dSQLite, "string_agg(x, '|') FILTER (WHERE active)", "GROUP_CONCAT(x, '|') FILTER (WHERE active)"},
		{dPostgres, dSQLServer, "string_agg(x, '|') FILTER (WHERE active)", "STRING_AGG(CASE WHEN active <> 0 THEN x END, '|')"},
		{dPostgres, dMySQL, "string_agg(x, '|') FILTER (WHERE v > 0)", "GROUP_CONCAT(CASE WHEN v > 0 THEN x END SEPARATOR '|')"},
		{dSQLite, dBigQuery, "GROUP_CONCAT(x) FILTER (WHERE v > 0)", "STRING_AGG(CASE WHEN v > 0 THEN x END, ',')"},
		{dOracle, dPostgres, "LISTAGG(x, ',') WITHIN GROUP (ORDER BY x) OVER (PARTITION BY d)", "STRING_AGG(CAST(x AS TEXT), ',') OVER (PARTITION BY d ORDER BY x ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)"},
		{dOracle, dSQLite, "LISTAGG(x, ',') WITHIN GROUP (ORDER BY x) OVER (PARTITION BY d)", "GROUP_CONCAT(x, ',') OVER (PARTITION BY d ORDER BY x NULLS LAST ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)"},
		{dOracle, dSnowflake, "LISTAGG(x, ',') WITHIN GROUP (ORDER BY x) OVER (PARTITION BY d)", "NULLIF(LISTAGG(x, ',') WITHIN GROUP (ORDER BY x) OVER (PARTITION BY d), '')"},
		{dPostgres, dOracle, "string_agg(x, ',') OVER (PARTITION BY d)", "LISTAGG(x, ',') OVER (PARTITION BY d)"},
		{dPostgres, dSnowflake, "string_agg(x, ',') OVER (PARTITION BY d)", "CASE WHEN COUNT(x) OVER (PARTITION BY d) = 0 THEN NULL ELSE LISTAGG(x, ',') OVER (PARTITION BY d) END"},
		{dPostgres, dMySQL, `"STRING_AGG"(x, ',')`, "`STRING_AGG`(x, ',')"},
		{dMySQL, dPostgres, "string_agg(x, sep), LISTAGG(x)", "string_agg(x, sep), LISTAGG(x)"},
		{dPostgres, dSQLServer, "group_concat(x), app.string_agg(x)", "group_concat(x), app.string_agg(x)"},
	} {
		wantTranspiled(t, "SELECT "+tc.source+" FROM t", tc.from, tc.to, "SELECT "+tc.want+" FROM t")
	}
}

func TestTextAggregateRefusals(t *testing.T) {
	for _, tc := range []struct {
		from, to          keywords.SQLDialect
		source, construct string
	}{
		{dOracle, dMySQL, "LISTAGG(x, ',' ON OVERFLOW TRUNCATE '...' WITH COUNT) WITHIN GROUP (ORDER BY x)", "ON OVERFLOW TRUNCATE"},
		{dOracle, dSQLServer, "LISTAGG(DISTINCT x)", "LISTAGG"},
		{dPostgres, dSQLite, "STRING_AGG(DISTINCT x, '|')", "DISTINCT"},
		{dMySQL, dPostgres, "GROUP_CONCAT(DISTINCT x ORDER BY k)", "ORDER BY"},
		{dMySQL, dBigQuery, "GROUP_CONCAT(DISTINCT x ORDER BY k)", "GROUP_CONCAT"},
		{dMySQL, dSnowflake, "GROUP_CONCAT(DISTINCT x ORDER BY k)", "GROUP_CONCAT"},
		{dMySQL, dSQLite, "GROUP_CONCAT(DISTINCT a, b)", "GROUP_CONCAT"},
		{dPostgres, dClickHouse, "STRING_AGG(x, ',' ORDER BY k)", "ORDER BY inside STRING_AGG"},
		{dOracle, dClickHouse, "LISTAGG(x) WITHIN GROUP (ORDER BY x)", "LISTAGG() WITHIN GROUP"},
		{dPostgres, dSQLServer, "string_agg(x, sep)", "separator"},
		{dPostgres, dBigQuery, "string_agg(x)", "STRING_AGG"},
		{dSQLServer, dPostgres, "STRING_AGG(x)", "STRING_AGG"},
		{dSQLite, dPostgres, "GROUP_CONCAT(a, b, c)", "GROUP_CONCAT"},
		{dBigQuery, dRedshift, "STRING_AGG(x, ',' ORDER BY x LIMIT 2)", "STRING_AGG"},
		{dOracle, dPostgres, "LISTAGG(DISTINCT x) OVER (PARTITION BY d)", "OVER"},
		{dSnowflake, dOracle, "LISTAGG(x)", "LISTAGG"},
		{dPostgres, dOracle, "STRING_AGG('', ',')", "STRING_AGG"},
		{dPostgres, dClickHouse, "STRING_AGG(x, ',') OVER (ORDER BY x)", "ORDER BY"},
		{dRedshift, dMySQL, "LISTAGG(DISTINCT x, ',')", "DISTINCT"},
		{dRedshift, dPostgres, "LISTAGG(x, sep)", "separator"},
		{dPostgres, dRedshift, "STRING_AGG(DISTINCT x, '')", "DISTINCT"},
		{dPostgres, dSnowflake, "STRING_AGG(x, ',') OVER (PARTITION BY k ROWS UNBOUNDED PRECEDING)", "OVER"},
		{dOracle, dBigQuery, "LISTAGG(x, ',') WITHIN GROUP (ORDER BY id) OVER (ORDER BY k)", "OVER"},
		{dOracle, dSQLite, "LISTAGG(x, ',') WITHIN GROUP (ORDER BY k) OVER (ORDER BY id)", "OVER"},
		{dPostgres, dSnowflake, "STRING_AGG(CAST(random() AS TEXT), ',')", "STRING_AGG"},
	} {
		if got := wantRefusal(t, "SELECT "+tc.source+" FROM t", tc.from, tc.to, tc.construct); got != nil && (got.Pos.Line != 1 || got.Pos.Column != 8 || got.Hint == "") {
			t.Errorf("%s: incomplete refusal %+v", tc.source, got)
		}
	}
	for _, to := range []keywords.SQLDialect{dBigQuery, dMySQL, dMariaDB, dSnowflake, dRedshift, dClickHouse} {
		for _, sep := range []string{"NULL", "sep"} {
			wantRefusal(t, "SELECT STRING_AGG(x, "+sep+") FROM t", dPostgres, to, "separator")
		}
	}
	for _, to := range []keywords.SQLDialect{dMySQL, dMariaDB, dSQLServer} {
		wantRefusal(t, "SELECT LISTAGG(x, ',') WITHIN GROUP (ORDER BY x) OVER (PARTITION BY d) FROM t", dOracle, to, "LISTAGG() OVER")
	}
	for _, to := range []keywords.SQLDialect{dOracle, dSnowflake, dRedshift} {
		wantRefusal(t, "SELECT STRING_AGG(x, ',') OVER (ORDER BY k) FROM t", dPostgres, to, "STRING_AGG() OVER")
	}
	_, err := Transpile("SELECT GROUP_CONCAT(DISTINCT a), GROUP_CONCAT(DISTINCT b) FROM t", dMySQL, dSQLServer)
	var many *UnsupportedConstructsError
	if !errors.As(err, &many) || len(many.Errors) != 2 || many.Errors[0].Pos.Column != 8 || many.Errors[1].Pos.Column != 34 {
		t.Errorf("expected both calls in source order, got %v", err)
	}
}

// groupConcat is ClickHouse's own spelling, with the separator in the first
// of two argument lists.
func TestTranspileClickHouseGroupConcat(t *testing.T) {
	wantTranspiled(t, "SELECT groupConcat(name) FROM t", dClickHouse, dPostgres, "SELECT STRING_AGG(CAST(name AS TEXT), '') FROM t")
	wantTranspiled(t, "SELECT groupConcat(', ')(name) FROM t", dClickHouse, dMySQL, "SELECT GROUP_CONCAT(name SEPARATOR ', ') FROM t")
	wantTranspiled(t, "SELECT groupConcat(name) FROM t", dPostgres, dMySQL, "SELECT groupConcat(name) FROM t")
	wantRefusal(t, "SELECT groupConcat(', ', 3)(name) FROM t", dClickHouse, dPostgres, "GROUPCONCAT()")
}
