// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package postgres_test

import (
	"context"
	"database/sql"
	"slices"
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

// Both engines receive only the fixed SELECTs in the test table. Bind the
// label separately to exercise the placeholders in both dialects.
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
	const prefix = "WITH scores (id, points, label) AS (VALUES (2, 10, CAST("
	const suffix = " AS TEXT)), (1, NULL, 'a'), (5, -1, 'beta'), (4, NULL, NULL), (3, 10, 'Alpha'), (6, 0, 'able')) "
	const pgScores = prefix + "$1" + suffix
	const liteScores = prefix + "?" + suffix
	const pg, lite = keywords.DialectPostgreSQL, keywords.DialectSQLite
	n := func(v int64) sql.NullInt64 { return sql.NullInt64{Int64: v, Valid: true} }
	null := sql.NullInt64{}
	cases := []struct {
		name           string
		from           keywords.SQLDialect
		source, target string
		want           []scoreRow
	}{
		{
			"pg_fetch_across_ties", pg,
			pgScores + `SELECT id, points FROM scores ORDER BY points DESC, id OFFSET 1 ROW FETCH NEXT 3 ROWS ONLY`,
			liteScores + `SELECT id, points FROM scores ORDER BY points DESC NULLS FIRST, id NULLS LAST LIMIT 3 OFFSET 1`,
			[]scoreRow{{4, null}, {2, n(10)}, {3, n(10)}},
		},
		{
			"pg_offset_only", pg,
			pgScores + `SELECT id, points FROM scores ORDER BY points, id OFFSET 3`,
			liteScores + `SELECT id, points FROM scores ORDER BY points NULLS LAST, id NULLS LAST LIMIT -1 OFFSET 3`,
			[]scoreRow{{3, n(10)}, {1, null}, {4, null}},
		},
		{
			"pg_rank", pg,
			pgScores + `SELECT id, RANK() OVER (ORDER BY points DESC) FROM scores ORDER BY id`,
			liteScores + `SELECT id, RANK() OVER (ORDER BY points DESC NULLS FIRST) FROM scores ORDER BY id NULLS LAST`,
			[]scoreRow{{1, n(1)}, {2, n(3)}, {3, n(3)}, {4, n(1)}, {5, n(6)}, {6, n(5)}},
		},
		{
			"pg_ilike", pg,
			pgScores + `SELECT id, points FROM scores WHERE label ILIKE 'a%' ORDER BY points, id`,
			liteScores + `SELECT id, points FROM scores WHERE LOWER(label) LIKE LOWER('a%') ORDER BY points NULLS LAST, id NULLS LAST`,
			[]scoreRow{{6, n(0)}, {2, n(10)}, {3, n(10)}, {1, null}},
		},
		{
			"sqlite_unbounded_limit", lite,
			liteScores + `SELECT id, points FROM scores ORDER BY points, id LIMIT -1 OFFSET 1`,
			pgScores + `SELECT id, points FROM scores ORDER BY points NULLS FIRST, id NULLS FIRST OFFSET 1`,
			[]scoreRow{{4, null}, {5, n(-1)}, {6, n(0)}, {2, n(10)}, {3, n(10)}},
		},
		{
			"sqlite_dense_rank", lite,
			liteScores + `SELECT id, DENSE_RANK() OVER (ORDER BY points DESC) FROM scores ORDER BY id`,
			pgScores + `SELECT id, DENSE_RANK() OVER (ORDER BY points DESC NULLS LAST) FROM scores ORDER BY id NULLS FIRST`,
			[]scoreRow{{1, n(4)}, {2, n(1)}, {3, n(1)}, {4, n(4)}, {5, n(3)}, {6, n(2)}},
		},
		{
			"sqlite_ifnull_ordinal", lite,
			liteScores + `SELECT id, IFNULL(points, 0) FROM scores ORDER BY 2 DESC, id DESC`,
			pgScores + `SELECT id, COALESCE(points, 0) FROM scores ORDER BY 2 DESC NULLS LAST, id DESC NULLS LAST`,
			[]scoreRow{{3, n(10)}, {2, n(10)}, {6, n(0)}, {4, n(0)}, {1, n(0)}, {5, n(-1)}},
		},
		{
			"sqlite_iif", lite,
			liteScores + `SELECT id, IIF(points < 0, NULL, points) AS adjusted FROM scores ORDER BY points DESC, id LIMIT 4 OFFSET 1`,
			pgScores + `SELECT id, CASE WHEN points < 0 THEN NULL ELSE points END AS adjusted FROM scores ORDER BY points DESC NULLS LAST, id NULLS FIRST LIMIT 4 OFFSET 1`,
			[]scoreRow{{3, n(10)}, {6, n(0)}, {5, null}, {1, null}},
		},
		{
			// The alias wins over the input scores.points. In PostgreSQL
			// the rewritten CASE can also inherit the name points.
			"sqlite_quoted_alias_ties", lite,
			liteScores + `SELECT CASE WHEN id < 4 THEN 1 ELSE 2 END AS "POINTS", IIF(points < 0, NULL, points) FROM scores ORDER BY "Points", id DESC`,
			pgScores + `SELECT CASE WHEN id < 4 THEN 1 ELSE 2 END AS POINTS, CASE WHEN points < 0 THEN NULL ELSE points END FROM scores ORDER BY 1 NULLS FIRST, id DESC NULLS LAST`,
			[]scoreRow{{1, n(10)}, {1, n(10)}, {1, null}, {2, n(0)}, {2, null}, {2, null}},
		},
		{
			"sqlite_quoted_duplicate_alias", lite,
			liteScores + `SELECT id AS "points", points AS "POINTS" FROM scores ORDER BY "POINTS" DESC`,
			pgScores + `SELECT id AS points, points AS POINTS FROM scores ORDER BY 1 DESC NULLS LAST`,
			[]scoreRow{{6, n(0)}, {5, n(-1)}, {4, null}, {3, n(10)}, {2, n(10)}, {1, null}},
		},
		{
			// The explicit alias wins even after a projected input column
			// of the same name. The qualified input only breaks ties.
			"sqlite_alias_after_input", lite,
			liteScores + `SELECT scores.id, points AS "ID" FROM scores ORDER BY "id", scores.id DESC`,
			pgScores + `SELECT scores.id, points AS ID FROM scores ORDER BY 2 NULLS FIRST, scores.id DESC NULLS LAST`,
			[]scoreRow{{4, null}, {1, null}, {5, n(-1)}, {6, n(0)}, {3, n(10)}, {2, n(10)}},
		},
		{
			"sqlite_unquoted_duplicate_alias", lite,
			liteScores + `SELECT id AS points, points AS POINTS FROM scores ORDER BY points DESC`,
			pgScores + `SELECT id AS points, points AS POINTS FROM scores ORDER BY 1 DESC NULLS LAST`,
			[]scoreRow{{6, n(0)}, {5, n(-1)}, {4, null}, {3, n(10)}, {2, n(10)}, {1, null}},
		},
		{
			"sqlite_quoted_alias_qualified_input", lite,
			liteScores + `SELECT id AS "POINTS", IIF(points < 0, NULL, points) FROM scores ORDER BY scores.points DESC, id`,
			pgScores + `SELECT id AS POINTS, CASE WHEN points < 0 THEN NULL ELSE points END FROM scores ORDER BY scores.points DESC NULLS LAST, id NULLS FIRST`,
			[]scoreRow{{2, n(10)}, {3, n(10)}, {6, n(0)}, {5, null}, {1, null}, {4, null}},
		},
		{
			"sqlite_iif_qualified", lite,
			liteScores + `SELECT id, IIF(points < 0, NULL, points) FROM scores ORDER BY scores.points DESC, id LIMIT 4 OFFSET 1`,
			pgScores + `SELECT id, CASE WHEN points < 0 THEN NULL ELSE points END FROM scores ORDER BY scores.points DESC NULLS LAST, id NULLS FIRST LIMIT 4 OFFSET 1`,
			[]scoreRow{{3, n(10)}, {6, n(0)}, {5, null}, {1, null}},
		},
		{
			// After UNION ALL the sort key deliberately names the result, so
			// the negative score sorts with the NULLs rather than before them.
			"sqlite_union_result_order", lite,
			liteScores + `SELECT id, IIF(points < 0, NULL, points) AS points FROM scores WHERE id > 3 UNION ALL SELECT id, points FROM scores WHERE id <= 3 ORDER BY points DESC, id LIMIT 4 OFFSET 1`,
			pgScores + `SELECT id, CASE WHEN points < 0 THEN NULL ELSE points END AS points FROM scores WHERE id > 3 UNION ALL SELECT id, points FROM scores WHERE id <= 3 ORDER BY points DESC NULLS LAST, id NULLS FIRST LIMIT 4 OFFSET 1`,
			[]scoreRow{{3, n(10)}, {6, n(0)}, {1, null}, {4, null}},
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
				gotSQL, err := gosqlx.Transpile(tc.source, tc.from, to)
				if err != nil {
					t.Fatalf("transpile %s to %s: %v", tc.source, to, err)
				}
				// Require a byte-for-byte match before executing the target fixture.
				if gotSQL != tc.target {
					t.Fatalf("translation = %q, want %q", gotSQL, tc.target)
				}
				pgSQL, sqliteSQL := tc.source, tc.target
				if tc.from == lite {
					pgSQL, sqliteSQL = tc.target, tc.source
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
