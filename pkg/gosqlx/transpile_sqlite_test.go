// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"database/sql"
	"errors"
	"slices"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// TestTranspileSQLiteRows checks values and order on a real SQLite engine
// (#1149). Only the fixed SELECTs below are eligible for execution.
func TestTranspileSQLiteRows(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	// The duplicate 4 needs an explicit tie-breaker. PostgreSQL and SQLite
	// disagree on where NULL sorts, including inside a window.
	const data = " FROM (SELECT 4 AS id, 4 AS v UNION ALL SELECT 2, NULL UNION ALL SELECT 3, -2 UNION ALL SELECT 1, 4) AS t"
	type row [2]any
	cases := []struct {
		name    string
		from    keywords.SQLDialect
		query   string
		args    []any
		want    []row
		refusal string
	}{
		{name: "ascending", from: keywords.DialectPostgreSQL,
			query: "SELECT id, v" + data + " ORDER BY v, id",
			want:  []row{{int64(3), int64(-2)}, {int64(1), int64(4)}, {int64(4), int64(4)}, {int64(2), nil}}},
		{name: "descending fetch", from: keywords.DialectPostgreSQL,
			query: "SELECT id, v" + data + " ORDER BY v DESC, id FETCH FIRST 2 ROWS ONLY",
			want:  []row{{int64(2), nil}, {int64(1), int64(4)}}},
		{name: "window", from: keywords.DialectPostgreSQL,
			query: "SELECT id, ROW_NUMBER() OVER (ORDER BY v, id)" + data + " ORDER BY id",
			want:  []row{{int64(1), int64(2)}, {int64(2), int64(4)}, {int64(3), int64(1)}, {int64(4), int64(3)}}},
		// TOP cuts through the tied 4s. Only the CTE's column names are
		// visible to the outer query.
		{name: "sqlserver top with CTE aliases", from: keywords.DialectSQLServer,
			query: "WITH scores(player, points) AS (SELECT id, v" + data + ")" +
				" SELECT TOP 3 player, points FROM scores ORDER BY points, player",
			want: []row{{int64(2), nil}, {int64(3), int64(-2)}, {int64(1), int64(4)}}},
		// ClickHouse limits only the last branch and sorts NULL last.
		// The outer sort fixes the order across branches.
		{name: "clickhouse last branch limit", from: keywords.DialectClickHouse,
			query: "SELECT id, v FROM (SELECT 5 AS id, 9 AS v UNION ALL SELECT id, v" + data +
				" ORDER BY v, id LIMIT 2) AS picked ORDER BY id",
			want: []row{{int64(1), int64(4)}, {int64(3), int64(-2)}, {int64(5), int64(9)}}},
		// Oracle applies FETCH to the whole union, with NULL first for DESC.
		{name: "oracle compound fetch", from: keywords.DialectOracle,
			query: "SELECT 3 AS id, 4 AS v FROM DUAL UNION ALL SELECT 2, NULL FROM DUAL" +
				" UNION ALL SELECT 1, 4 FROM DUAL ORDER BY v DESC, id FETCH FIRST 2 ROWS ONLY",
			want: []row{{int64(2), nil}, {int64(1), int64(4)}}},
		{name: "null arithmetic", from: keywords.DialectMySQL,
			query: "SELECT id, ISNULL(v) + 2 * COALESCE(v, 0)" + data + " ORDER BY id",
			want:  []row{{int64(1), int64(8)}, {int64(2), int64(1)}, {int64(3), int64(-4)}, {int64(4), int64(8)}}},
		{name: "leap day", from: keywords.DialectPostgreSQL,
			query: "SELECT DATE '2024-02-28' + 1, DATE '2024-03-01' - DATE '2024-02-28'",
			want:  []row{{"2024-02-29", int64(2)}}},
		{name: "substring", from: keywords.DialectPostgreSQL,
			query: "SELECT SUBSTRING('abcde' FROM 2 FOR 3), SUBSTRING(NULL FROM 2 FOR 3)",
			want:  []row{{"bcd", nil}}},
		{name: "trim both and null", from: keywords.DialectMySQL,
			query: "SELECT TRIM(BOTH 'x' FROM CAST(name AS CHAR)), TRIM(BOTH 'x' FROM NULL) FROM (SELECT 'xxaxxbxx' AS name) AS t",
			want:  []row{{"axxb", nil}}},
		{name: "trim direction", from: keywords.DialectMySQL,
			query: "SELECT TRIM(LEADING '猫' FROM '猫猫a猫'), TRIM(TRAILING '猫' FROM '猫a猫猫')",
			want:  []row{{"a猫", "猫a"}}},
		{name: "trim defaults", from: keywords.DialectMySQL,
			query: "SELECT TRIM(LEADING FROM '  a  '), TRIM('x' FROM 'xxaxx')",
			want:  []row{{"a  ", "a"}}},
		{name: "trim trailing space and nested", from: keywords.DialectMySQL,
			query: "SELECT TRIM(TRAILING FROM '  a  '), TRIM(BOTH 'x' FROM TRIM(LEADING 'y' FROM 'yxax'))",
			want:  []row{{"  a", "a"}}},
		{name: "trim parameter order", from: keywords.DialectMySQL,
			query: "SELECT TRIM(BOTH 'x' FROM CAST(? AS CHAR)), ?", args: []any{"xxaxx", "sentinel"},
			want: []row{{"a", "sentinel"}}},
		// MySQL 8.4 and MariaDB 11.8 give 1 for TRIM(BOTH 'x' FROM b) = c with
		// BLOB columns. SQLite's text result never equals a BLOB, so it gives 0.
		{name: "trim blob column", from: keywords.DialectMySQL,
			query: "SELECT TRIM(BOTH 'x' FROM b) = c FROM (SELECT X'784178' AS b, X'41' AS c) AS t", refusal: "TRIM(... BOTH ...)"},
		{name: "trim untyped bind", from: keywords.DialectMariaDB,
			query: "SELECT TRIM(BOTH 'x' FROM ?)", refusal: "TRIM(... BOTH ...)"},
		// MySQL reads 0x78 here as "x". SQLite converts it to the text "120".
		{name: "trim hex input", from: keywords.DialectMySQL,
			query: "SELECT TRIM(BOTH 'x' FROM 0x78)", refusal: "TRIM(... BOTH ...)"},
		{name: "trim parenthesized hex input", from: keywords.DialectMariaDB,
			query: "SELECT TRIM(BOTH 'x' FROM ((0x78)))", refusal: "TRIM(... BOTH ...)"},
		{name: "trim decimal input", from: keywords.DialectMySQL,
			query: "SELECT TRIM(BOTH 'x' FROM 1.00)", refusal: "TRIM(... BOTH ...)"},
		{name: "trim nested hex input", from: keywords.DialectMySQL,
			query: "SELECT TRIM(BOTH 'x' FROM LTRIM(0x78))", refusal: "TRIM(... BOTH ...)"},
		// MySQL removes repeated copies of "ab", leaving "a". SQLite's
		// trim('abaab', 'ab') removes every a and b, leaving an empty string.
		{name: "trim substring", from: keywords.DialectMySQL,
			query: "SELECT TRIM(BOTH 'ab' FROM 'abaab')", refusal: "TRIM(... BOTH ...)"},
		{name: "trim variable", from: keywords.DialectMySQL,
			query: "SELECT TRIM(c FROM 'abc') FROM (SELECT 'ab' AS c) AS t", refusal: "TRIM(... FROM ...)"},
		{name: "trim bit string", from: keywords.DialectMySQL,
			query: "SELECT TRIM(BOTH B'1' FROM '11')", refusal: "TRIM(... BOTH ...)"},
		{name: "multiset difference", from: keywords.DialectPostgreSQL,
			query: "SELECT 1 EXCEPT ALL SELECT 1", refusal: "EXCEPT ALL"},
		{name: "quantified comparison", from: keywords.DialectSQLServer,
			query: "SELECT 1 WHERE 2 > ALL (SELECT 1)", refusal: "ANY / SOME / ALL (subquery)"},
	}
	var attempted, matched, refused int
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			attempted++
			out, err := Transpile(tc.query, tc.from, keywords.DialectSQLite)
			if tc.refusal != "" {
				var u *transpiler.UnsupportedConstructError
				if !errors.As(err, &u) || u.Target != keywords.DialectSQLite ||
					u.Output || u.Construct != tc.refusal || out != "" {
					t.Fatalf("got %q, %v; want SQLite refusal for %q and no SQL", out, err, tc.refusal)
				}
				refused++
				return
			}
			if err != nil {
				t.Fatalf("transpile %q: %v", tc.query, err)
			}
			rows, err := db.Query(out, tc.args...)
			if err != nil {
				t.Fatalf("SQLite rejected %q: %v", out, err)
			}
			defer func() { _ = rows.Close() }()
			var got []row
			for rows.Next() {
				var r row
				if err := rows.Scan(&r[0], &r[1]); err != nil {
					t.Fatal(err)
				}
				got = append(got, r)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("%q: got %#v, want %#v", out, got, tc.want)
			}
			matched++
		})
	}
	t.Logf("SQLite: %d SELECTs attempted, %d matched expected rows, %d expected refusals", attempted, matched, refused)
}
