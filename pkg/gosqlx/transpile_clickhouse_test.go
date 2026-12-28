// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The two 4s are peers for RANK. The outer ORDER BY breaks ties for
// pagination. Team is non-nullable, so a ROLLUP subtotal must not become 0.
var scoreQueries = []struct {
	name                             string
	from                             keywords.SQLDialect
	source, clickhouse, oracle, rows string
}{
	{"descending page", keywords.DialectPostgreSQL,
		"SELECT id, v FROM scores ORDER BY v DESC, id LIMIT 2",
		"SELECT id, v FROM scores ORDER BY v DESC NULLS FIRST, id LIMIT 2",
		"SELECT id, v FROM scores ORDER BY v DESC, id FETCH FIRST 2 ROWS ONLY",
		"2\t\\N\n1\t4\n"},
	{"subtotal", keywords.DialectPostgreSQL,
		"SELECT team, SUM(v) FROM scores GROUP BY ROLLUP(team) ORDER BY team",
		"SELECT team, SUM(v) FROM scores GROUP BY ROLLUP(team) ORDER BY team SETTINGS group_by_use_nulls = 1",
		"SELECT team, SUM(v) FROM scores GROUP BY ROLLUP(team) ORDER BY team",
		"1\t4\n2\t2\n\\N\t6\n"},
	{"peer ranks", keywords.DialectSQLite,
		"SELECT id, RANK() OVER (ORDER BY v) FROM scores ORDER BY id",
		"SELECT id, RANK() OVER (ORDER BY v NULLS FIRST) FROM scores ORDER BY id NULLS FIRST",
		"SELECT id, RANK() OVER (ORDER BY v NULLS FIRST) FROM scores ORDER BY id NULLS FIRST",
		"1\t3\n2\t1\n3\t2\n4\t3\n"},
	{"comma limit", keywords.DialectMySQL,
		"SELECT id, v FROM scores ORDER BY v, id LIMIT 1, 2",
		"SELECT id, v FROM scores ORDER BY v NULLS FIRST, id NULLS FIRST LIMIT 2 OFFSET 1",
		"SELECT id, v FROM scores ORDER BY v NULLS FIRST, id NULLS FIRST OFFSET 1 ROWS FETCH FIRST 2 ROWS ONLY",
		"3\t-2\n1\t4\n"},
	{"null fallback", keywords.DialectMariaDB,
		"SELECT id, ifNull(v, 99) FROM scores ORDER BY id",
		"SELECT id, ifNull(v, 99) FROM scores ORDER BY id NULLS FIRST",
		"SELECT id, COALESCE(v, 99) FROM scores ORDER BY id NULLS FIRST",
		"1\t4\n2\t99\n3\t-2\n4\t4\n"},
	{"top", keywords.DialectSQLServer,
		"SELECT TOP 2 id, v FROM scores ORDER BY v, id",
		"SELECT id, v FROM scores ORDER BY v NULLS FIRST, id NULLS FIRST LIMIT 2",
		"SELECT id, v FROM scores ORDER BY v NULLS FIRST, id NULLS FIRST FETCH FIRST 2 ROWS ONLY",
		"2\t\\N\n3\t-2\n"},
	{"lag boundary", keywords.DialectOracle,
		"SELECT id, lag(v) OVER (ORDER BY id) FROM scores ORDER BY id",
		"SELECT id, lag(v, 1, NULL) OVER (ORDER BY id) FROM scores ORDER BY id",
		"",
		"1\t\\N\n2\t4\n3\t\\N\n4\t-2\n"},
}

// Check the exact text before any query can reach an engine.
func scoreSQL(t *testing.T, from, to keywords.SQLDialect, source, want string) string {
	t.Helper()
	got, err := gosqlx.Transpile(source, from, to)
	if err != nil || got != want {
		t.Fatalf("to %s: got %q, %v; want %q", to, got, err, want)
	}
	return got
}

// These checks run everywhere. Oracle is a translation target only (#1149).
func TestTranspileScoreQueries(t *testing.T) {
	t.Run("clickhouse/descending page", func(t *testing.T) {
		// ClickHouse sorts NULL last even in descending order.
		scoreSQL(t, keywords.DialectClickHouse, keywords.DialectOracle,
			"SELECT id, v FROM scores ORDER BY v DESC, id LIMIT 2",
			"SELECT id, v FROM scores ORDER BY v DESC NULLS LAST, id FETCH FIRST 2 ROWS ONLY")
	})
	for _, tc := range scoreQueries {
		t.Run(string(tc.from)+"/"+tc.name, func(t *testing.T) {
			scoreSQL(t, tc.from, keywords.DialectClickHouse, tc.source, tc.clickhouse)
			if tc.from != keywords.DialectOracle {
				scoreSQL(t, tc.from, keywords.DialectOracle, tc.source, tc.oracle)
			}
		})
	}
}

// ClickHouse Local executes the real query engine with a fresh Memory
// table per SELECT. No database server, credentials or listener are needed.
func TestTranspileClickHouseRows(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Skip("requires a GitHub-hosted Linux runner")
	}
	// The race shard has a 120s deadline for all of pkg/gosqlx.
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	// Docker Official Image clickhouse:25.8.33.6-jammy. The first invocation
	// includes the image pull. Each fixture gets its own isolated process.
	const image = "docker.io/library/clickhouse@sha256:2bb169cb018653dea238beca6de182bbce696972543019f1f0843a5e24228897"
	const setup = "CREATE TEMPORARY TABLE scores (id Int32, team Int32, v Nullable(Int32)) ENGINE = Memory;\n" +
		"INSERT INTO scores VALUES (4, 2, 4), (2, 1, NULL), (3, 2, -2), (1, 1, 4);\n"
	for _, tc := range scoreQueries {
		t.Run(string(tc.from)+"/"+tc.name, func(t *testing.T) {
			query := scoreSQL(t, tc.from, keywords.DialectClickHouse, tc.source, tc.clickhouse)
			cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--network=none",
				"--cap-drop=ALL", "--memory=1g", "--cpus=2", "--user=clickhouse",
				"--workdir=/tmp", "--env=HOME=/tmp", "--entrypoint=clickhouse", image,
				"local", "--max_threads=2", "--max_execution_time=8",
				"--format=TabSeparated", "--query", setup+query)
			cmd.WaitDelay = 2 * time.Second
			// Keep image pull progress and warnings off the row stream.
			got, err := cmd.Output()
			if err != nil {
				if exit, ok := err.(*exec.ExitError); ok {
					t.Logf("ClickHouse Local: %.1024s", exit.Stderr)
				}
				t.Fatalf("execute %q: %v", query, err)
			}
			// TabSeparated encodes SQL NULL as \N. Compare the entire ordered
			// output, including row and column boundaries.
			if string(got) != tc.rows {
				t.Fatalf("%q: got %q, want %q", query, got, tc.rows)
			}
		})
	}
}
