// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package mysql_test

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// Compare ordered values and SQL NULLs independent of the drivers' wire types.
// Only the fixed, read-only SELECTs below and their translations are executed.
type queryPair [2]sql.NullString

func checkQueryPairs(t *testing.T, db *sql.DB, query string, args []any, want []queryPair) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Error(err)
		}
	}()
	var got []queryPair
	for rows.Next() {
		var r queryPair
		if err := rows.Scan(&r[0], &r[1]); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%s: got %v, want %v", query, got, want)
	}
}

func TestTranspileMySQLFamilyRows(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	db.SetMaxOpenConns(1)
	const data = " FROM (SELECT 4 AS id, 4 AS v UNION ALL SELECT 2, NULL UNION ALL SELECT 3, -2 UNION ALL SELECT 1, 4) AS t"
	const binding = "SELECT TRIM(BOTH 'x' FROM CAST(? AS CHAR)), ?"
	val := func(s string) sql.NullString { return sql.NullString{String: s, Valid: true} }
	var null sql.NullString
	cases := []struct {
		name       string
		fromSQLite bool
		query      string
		args       []any
		want       []queryPair
	}{
		{"nulls last", true, "SELECT id, v" + data + " ORDER BY v NULLS LAST, id", nil,
			[]queryPair{{val("3"), val("-2")}, {val("1"), val("4")}, {val("4"), val("4")}, {val("2"), null}}},
		{"nulls first window", true, "SELECT id, ROW_NUMBER() OVER (ORDER BY v DESC NULLS FIRST, id)" + data + " ORDER BY id", nil,
			[]queryPair{{val("1"), val("2")}, {val("2"), val("1")}, {val("3"), val("4")}, {val("4"), val("3")}}},
		{"truncate toward zero", true, "SELECT CAST(-3.9 AS INTEGER), CAST(3.9 AS INTEGER)", nil,
			[]queryPair{{val("-3"), val("3")}}},
		{"null arithmetic", false, "SELECT id, ISNULL(v) + 2 * COALESCE(v, 0)" + data + " ORDER BY id", nil,
			[]queryPair{{val("1"), val("8")}, {val("2"), val("1")}, {val("3"), val("-4")}, {val("4"), val("8")}}},
		{"text bind", false, binding, []any{"xxaxx", "second"}, []queryPair{{val("a"), val("second")}}},
		{"text bytes bind", false, binding, []any{[]byte("xxaxx"), "second"}, []queryPair{{val("a"), val("second")}}},
		{"null bind", false, binding, []any{nil, "second"}, []queryPair{{null, val("second")}}},
	}
	for _, server := range []struct {
		dialect   keywords.SQLDialect
		start     func(*testing.T) *sql.DB
		peer      keywords.SQLDialect
		startPeer func(*testing.T) *sql.DB
	}{
		{keywords.DialectMySQL, startMySQL, keywords.DialectMariaDB, startMariaDB},
		{keywords.DialectMariaDB, startMariaDB, keywords.DialectMySQL, startMySQL},
	} {
		t.Run(string(server.dialect), func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					from, to := server.dialect, keywords.DialectSQLite
					if tc.fromSQLite {
						from, to = to, from
					}
					out, err := gosqlx.Transpile(tc.query, from, to)
					if err != nil {
						t.Fatal(err)
					}
					sqliteSQL, serverSQL := out, tc.query
					if tc.fromSQLite {
						sqliteSQL, serverSQL = tc.query, out
					}
					checkQueryPairs(t, db, sqliteSQL, tc.args, tc.want)
					t.Run("server", func(t *testing.T) {
						checkQueryPairs(t, server.start(t), serverSQL, tc.args, tc.want)
					})
					if !tc.fromSQLite {
						// Run the same source against both targets. Neither
						// protocol compatibility nor a successful parse proves parity.
						peerSQL, err := gosqlx.Transpile(tc.query, from, server.peer)
						if err != nil {
							t.Fatal(err)
						}
						t.Run("to_"+string(server.peer), func(t *testing.T) {
							checkQueryPairs(t, server.startPeer(t), peerSQL, tc.args, tc.want)
						})
					}
				})
			}

			// A text-only comparison would conceal #1176. Compare a binary
			// result to a BLOB inside each engine before scanning the result.
			t.Run("binary comparison", func(t *testing.T) {
				const blobs = " FROM (SELECT X'784178' AS b, X'41' AS c) AS t"
				const source = "SELECT TRIM(BOTH 'x' FROM b) = c, 1" + blobs
				const unsafeRewrite = "SELECT TRIM(b, 'x') = c, 1" + blobs
				out, err := gosqlx.Transpile(source, server.dialect, keywords.DialectSQLite)
				var refusal *transpiler.UnsupportedConstructError
				if out != "" || !errors.As(err, &refusal) || refusal.Construct != "TRIM(... BOTH ...)" || refusal.Output || refusal.Target != keywords.DialectSQLite {
					t.Fatalf("expected an input refusal, got %q, %v", out, err)
				}
				checkQueryPairs(t, db, unsafeRewrite, nil, []queryPair{{val("0"), val("1")}})
				t.Run("server", func(t *testing.T) {
					checkQueryPairs(t, server.start(t), source, nil, []queryPair{{val("1"), val("1")}})
				})
			})
		})
	}
}
