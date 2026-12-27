// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package postgres_test

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

type scoreRow struct {
	id    int
	value sql.NullInt64
}

// Prepare only the fixed SELECTs below and their translations. Bind the
// label separately so the fixture also exercises the target's placeholders.
func readScores(t *testing.T, db *sql.DB, query string) []scoreRow {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stmt, err := db.PrepareContext(ctx, query)
	if err != nil {
		t.Fatalf("prepare %s: %v", query, err)
	}
	defer func() {
		if err := stmt.Close(); err != nil {
			t.Errorf("close statement: %v", err)
		}
	}()
	rows, err := stmt.QueryContext(ctx, "ALPHA")
	if err != nil {
		t.Fatalf("query %s: %v", query, err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close rows for %s: %v", query, err)
		}
	}()

	var got []scoreRow
	for rows.Next() {
		var r scoreRow
		if err := rows.Scan(&r.id, &r.value); err != nil {
			t.Fatalf("scan %s: %v", query, err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read %s: %v", query, err)
	}
	return got
}

func TestTranspilePostgresSQLite(t *testing.T) {
	// Break ties by id in the result, but preserve peers inside RANK.
	const scores = `WITH scores(id, points, label) AS (VALUES
		(2, 10, CAST(? AS TEXT)), (1, NULL, 'a'), (5, -1, 'beta'),
		(4, NULL, NULL), (3, 10, 'Alpha'), (6, 0, 'able'))
		`
	const pg, lite = keywords.DialectPostgreSQL, keywords.DialectSQLite
	n := func(v int64) sql.NullInt64 { return sql.NullInt64{Int64: v, Valid: true} }
	null := sql.NullInt64{}
	cases := []struct {
		name  string
		from  keywords.SQLDialect
		query string
		want  []scoreRow
	}{
		{
			"pg_fetch_across_ties", pg,
			`SELECT id, points FROM scores ORDER BY points DESC, id OFFSET 1 ROW FETCH NEXT 3 ROWS ONLY`,
			[]scoreRow{{4, null}, {2, n(10)}, {3, n(10)}},
		},
		{
			"pg_offset_only", pg,
			`SELECT id, points FROM scores ORDER BY points, id OFFSET 3`,
			[]scoreRow{{3, n(10)}, {1, null}, {4, null}},
		},
		{
			"pg_rank", pg,
			`SELECT id, RANK() OVER (ORDER BY points DESC) FROM scores ORDER BY id`,
			[]scoreRow{{1, n(1)}, {2, n(3)}, {3, n(3)}, {4, n(1)}, {5, n(6)}, {6, n(5)}},
		},
		{
			"pg_ilike", pg,
			`SELECT id, points FROM scores WHERE label ILIKE 'a%' ORDER BY points, id`,
			[]scoreRow{{6, n(0)}, {2, n(10)}, {3, n(10)}, {1, null}},
		},
		{
			"sqlite_unbounded_limit", lite,
			`SELECT id, points FROM scores ORDER BY points, id LIMIT -1 OFFSET 1`,
			[]scoreRow{{4, null}, {5, n(-1)}, {6, n(0)}, {2, n(10)}, {3, n(10)}},
		},
		{
			"sqlite_dense_rank", lite,
			`SELECT id, DENSE_RANK() OVER (ORDER BY points DESC) FROM scores ORDER BY id`,
			[]scoreRow{{1, n(4)}, {2, n(1)}, {3, n(1)}, {4, n(4)}, {5, n(3)}, {6, n(2)}},
		},
		{
			"sqlite_ifnull_ordinal", lite,
			`SELECT id, IFNULL(points, 0) FROM scores ORDER BY 2 DESC, id DESC`,
			[]scoreRow{{3, n(10)}, {2, n(10)}, {6, n(0)}, {4, n(0)}, {1, n(0)}, {5, n(-1)}},
		},
		{
			"sqlite_iif", lite,
			`SELECT id, IIF(points < 0, NULL, points) AS adjusted FROM scores ORDER BY points DESC, id LIMIT 4 OFFSET 1`,
			[]scoreRow{{3, n(10)}, {6, n(0)}, {5, null}, {1, null}},
		},
		{
			"sqlite_iif_qualified", lite,
			`SELECT id, IIF(points < 0, NULL, points) FROM scores ORDER BY scores.points DESC, id LIMIT 4 OFFSET 1`,
			[]scoreRow{{3, n(10)}, {6, n(0)}, {5, null}, {1, null}},
		},
	}

	sqlite, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := sqlite.Close(); err != nil {
			t.Errorf("close SQLite: %v", err)
		}
	}()
	sqlite.SetMaxOpenConns(1)

	// Keep the SQLite oracle active under -short and without Docker. The
	// differential subtest shares one ephemeral PostgreSQL server across cases.
	check := func(t *testing.T, postgres *sql.DB) {
		t.Helper()
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				to := lite
				if tc.from == lite {
					to = pg
				}
				source := scores + tc.query
				if tc.from == pg {
					source = strings.Replace(source, "?", "$1", 1)
				}
				target, err := gosqlx.Transpile(source, tc.from, to)
				if err != nil {
					t.Fatalf("transpile %s to %s: %v", source, to, err)
				}
				pgSQL, sqliteSQL := source, target
				if tc.from == lite {
					pgSQL, sqliteSQL = target, source
				}
				got := readScores(t, sqlite, sqliteSQL)
				if !slices.Equal(got, tc.want) {
					t.Errorf("SQLite %s gave %+v, want %+v", sqliteSQL, got, tc.want)
				}
				if postgres != nil {
					other := readScores(t, postgres, pgSQL)
					if !slices.Equal(other, got) || !slices.Equal(other, tc.want) {
						t.Errorf("PostgreSQL %s gave %+v, SQLite %s gave %+v, want %+v", pgSQL, other, sqliteSQL, got, tc.want)
					}
				}
			})
		}
	}
	t.Run("SQLite", func(t *testing.T) { check(t, nil) })
	t.Run("Differential", func(t *testing.T) { check(t, startPostgres(t)) })
}
