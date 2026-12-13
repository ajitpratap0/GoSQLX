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

package gosqlx_test

import (
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Allocation budgets (PLAN W0-04). Each budget is the allocs/op measured on
// the commit that introduced it. A change that adds allocations fails here; a
// change that removes them must lower the budget in the same PR (the test
// logs when a budget has slack). Budgets are skipped under -race, where
// instrumentation and randomised sync.Pool eviction change the counts, so CI
// runs them in a dedicated non-race step (.github/workflows/test.yml, build
// job). CI floats to the latest 1.27.x (go-version '1.27' with check-latest),
// so the toolchain patch level moves without a repo change. Counts can differ
// by a few allocations between patch levels (hence the upper-bound rule), and a
// Go patch release can therefore turn this step red on an unrelated PR. The fix
// is to re-measure the budgets on the new toolchain (or pin the build job's
// patch version), not to loosen the test.

// parseAllocBudget is allocs/op of Parse+ReleaseAST for the 11 portable queries.
var parseAllocBudget = map[string]float64{
	"simple_select": 3,
	"select_where":  16,
	"join":          15,
	"aggregate":     13,
	"subquery":      10,
	"cte":           16,
	"window":        9,
	"complex":       44,
	"insert":        17,
	"update":        13,
	"delete":        5,
}

// dialectAllocStatement pins each dialect to one medium real-world corpus
// statement by benchcorpus Statement.Key(), so a corpus or parser change cannot
// silently swap the measured statement.
var dialectAllocStatement = map[string]string{
	"postgresql": "realworld/postgresql/02_reporting.sql#0",
	"mysql":      "realworld/mysql/03_ddl_migrations.sql#0",
	"mariadb":    "realworld/mariadb/03_ddl_migrations.sql#1",
	"sqlserver":  "realworld/sqlserver/02_reporting.sql#0",
	"oracle":     "realworld/oracle/02_reporting.sql#5",
	"sqlite":     "realworld/sqlite/01_app_crud.sql#0",
	"snowflake":  "realworld/snowflake/02_reporting.sql#7",
	"clickhouse": "realworld/clickhouse/03_ddl_migrations.sql#2",
}

// dialectAllocBudget is allocs/op of ParseWithDialect+ReleaseAST for the
// statement pinned in dialectAllocStatement.
var dialectAllocBudget = map[string]float64{
	"postgresql": 29,
	"mysql":      50,
	"mariadb":    61,
	"sqlserver":  28,
	"oracle":     52,
	"sqlite":     47,
	"snowflake":  53,
	"clickhouse": 80,
}

const allocRuns = 200

func measureAllocs(t *testing.T, fn func() error) float64 {
	t.Helper()
	if err := fn(); err != nil {
		t.Fatalf("warm-up parse failed: %v", err)
	}
	return testing.AllocsPerRun(allocRuns, func() {
		if err := fn(); err != nil {
			t.Fatalf("parse failed: %v", err)
		}
	})
}

func checkBudget(t *testing.T, name string, budget map[string]float64, got float64) {
	t.Helper()
	want, ok := budget[name]
	switch {
	case !ok:
		t.Errorf("no allocation budget for %s (measured %.0f allocs/op); add it to the budget table", name, got)
	case got > want:
		t.Errorf("%s: %.0f allocs/op exceeds budget %.0f", name, got, want)
	case got < want:
		t.Logf("%s: %.0f allocs/op is under budget %.0f; lower the budget to lock in the gain", name, got, want)
	}
}

func skipAllocBudgets(t *testing.T) {
	t.Helper()
	if raceEnabled {
		t.Skip("allocation budgets are not meaningful under the race detector")
	}
}

func TestParseAllocBudget(t *testing.T) {
	skipAllocBudgets(t)
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatalf("load benchmark corpus: %v", err)
	}
	queries := set.Portable()
	if len(queries) != 11 {
		t.Fatalf("portable corpus has %d queries, want 11", len(queries))
	}
	for _, q := range queries {
		t.Run(q.ID, func(t *testing.T) {
			got := measureAllocs(t, func() error {
				tree, err := gosqlx.Parse(q.SQL)
				if err != nil {
					return err
				}
				ast.ReleaseAST(tree)
				return nil
			})
			checkBudget(t, q.ID, parseAllocBudget, got)
		})
	}
}

func TestParseWithDialectAllocBudget(t *testing.T) {
	skipAllocBudgets(t)
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatalf("load benchmark corpus: %v", err)
	}
	tested := 0
	dialects := make([]string, 0, len(dialectAllocStatement))
	for d := range dialectAllocStatement {
		dialects = append(dialects, d)
	}
	sort.Strings(dialects)
	for _, d := range dialects {
		key := dialectAllocStatement[d]
		dialect := keywords.SQLDialect(d)
		var sql string
		for _, st := range set.RealWorld(d) {
			if st.Key() == key {
				sql = st.SQL
				break
			}
		}
		if sql == "" {
			t.Errorf("%s: pinned statement %s not found in the corpus", d, key)
			continue
		}
		if tree, err := gosqlx.ParseWithDialect(sql, dialect); err != nil {
			t.Errorf("%s: pinned statement %s no longer parses: %v", d, key, err)
			continue
		} else {
			ast.ReleaseAST(tree)
		}
		tested++
		t.Run(d, func(t *testing.T) {
			t.Logf("measuring %s", key)
			got := measureAllocs(t, func() error {
				tree, err := gosqlx.ParseWithDialect(sql, dialect)
				if err != nil {
					return err
				}
				ast.ReleaseAST(tree)
				return nil
			})
			checkBudget(t, d, dialectAllocBudget, got)
		})
	}
	if tested != len(dialectAllocStatement) {
		t.Fatalf("measured %d dialects, want %d", tested, len(dialectAllocStatement))
	}
}

// extractMetadataAllocQuery holds the statements the ExtractMetadata budget is
// measured on. Parsing happens once, outside the measured function, so the
// budget counts only the extraction: the result slices, the string arenas
// that detach them from the SQL, and any AST Children slices the walk asks for.
var extractMetadataAllocQuery = map[string]string{
	// The query of BenchmarkExtractMetadata.
	"join_group_having": `SELECT
		u.name,
		COUNT(o.id) as order_count,
		UPPER(u.email)
	FROM users u
	LEFT JOIN orders o ON u.id = o.user_id
	WHERE u.active = true
	GROUP BY u.name, u.email
	HAVING COUNT(o.id) > 5
	ORDER BY order_count DESC`,
	"cte_window": `WITH recent AS (SELECT customer_id, total FROM sales.orders WHERE created_at > CURRENT_DATE - 7)
	SELECT r.customer_id, SUM(r.total) OVER (PARTITION BY r.customer_id ORDER BY r.total) AS running
	FROM recent r JOIN public.customers c ON c.id = r.customer_id`,
	"insert_select": `INSERT INTO audit_log (id, at) SELECT id, NOW() FROM users WHERE active = true`,
}

// extractMetadataAllocBudget is allocs/op of ExtractMetadata for the
// statements above and for testdata/real_world/19_geo_location_radius_search.sql
// ("realworld_geo", the file of BenchmarkExtractMetadataLarge).
var extractMetadataAllocBudget = map[string]float64{
	"join_group_having": 17,
	"cte_window":        20,
	"insert_select":     13,
	"realworld_geo":     59,
}

func TestExtractMetadataAllocBudget(t *testing.T) {
	skipAllocBudgets(t)
	queries := make(map[string]string, len(extractMetadataAllocQuery)+1)
	for name, sql := range extractMetadataAllocQuery {
		queries[name] = sql
	}
	geo, err := os.ReadFile(filepath.Join("..", "..", "testdata", "real_world", "19_geo_location_radius_search.sql")) // #nosec G304 -- repository testdata
	if err != nil {
		t.Fatalf("read realworld_geo: %v", err)
	}
	queries["realworld_geo"] = string(geo)

	names := make([]string, 0, len(queries))
	for name := range queries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			tree, err := gosqlx.Parse(queries[name])
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			got := measureAllocs(t, func() error {
				_ = gosqlx.ExtractMetadata(tree)
				return nil
			})
			checkBudget(t, name, extractMetadataAllocBudget, got)
		})
	}
	if len(names) != len(extractMetadataAllocBudget) {
		t.Fatalf("measured %d statements, budget table has %d", len(names), len(extractMetadataAllocBudget))
	}
}
