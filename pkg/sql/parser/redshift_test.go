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

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The forms follow the Redshift pages for QUALIFY, GROUP BY, CONNECT BY,
// EXCLUDE and COUNT under https://docs.aws.amazon.com/redshift/latest/dg/.
func TestRedshiftQueryForms(t *testing.T) {
	cases := []struct{ sql, want string }{
		{`SELECT * FROM t a QUALIFY row_number() OVER (ORDER BY x) = 1`, ``},
		{`SELECT * FROM t WHERE y > 0 QUALIFY row_number() OVER (ORDER BY x) = 1`, ``},
		{`SELECT * FROM t INNER JOIN u USING (id) QUALIFY row_number() OVER (ORDER BY x) = 1`, ``},
		{`SELECT * FROM t qualify`, `SELECT * FROM t AS qualify`},
		{`SELECT * FROM t qualify WHERE qualify.a = 1`, `SELECT * FROM t AS qualify WHERE qualify.a = 1`},
		{`SELECT a, sum(b) FROM t GROUP BY ALL HAVING sum(b) > 1`, ``},
		{`SELECT id FROM e WHERE LEVEL < 4 START WITH n = 'John' CONNECT BY PRIOR id = m`, ``},
		{`SELECT count(*) FROM e AS start CONNECT BY PRIOR id = m START WITH n = 'John'`, `SELECT count(*) FROM e start CONNECT BY PRIOR id = m START WITH n = 'John'`},
		{`SELECT a FROM t CONNECT BY PRIOR id = pid GROUP BY a`, ``},
		{`SELECT * EXCLUDE (a) FROM t`, ``},
		{`SELECT * EXCLUDE a, b FROM t`, `SELECT * EXCLUDE (a, b) FROM t`},
		{`SELECT t.* EXCLUDE a FROM t ORDER BY 1`, `SELECT t.* EXCLUDE (a) FROM t ORDER BY 1`},
		{`SELECT * EXCEPT SELECT * FROM u`, ``},
		{`SELECT APPROXIMATE COUNT(DISTINCT x) FROM t`, ``},
		{`SELECT approximate FROM t`, ``},
	}
	for _, tc := range cases {
		want := tc.want
		if want == "" {
			want = tc.sql
		}
		sql := tc.sql
		// The second round checks that the output reads back the same.
		for range 2 {
			tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectRedshift)
			if err != nil {
				t.Errorf("%s: %v", sql, err)
				break
			}
			if sql = tree.SQL(); sql != want {
				t.Errorf("%s: got %q, want %q", tc.sql, sql, want)
				break
			}
		}
	}
}

func TestRedshiftQueryFormsRefused(t *testing.T) {
	for _, sql := range []string{
		`SELECT * FROM t QUALIFY row_number() OVER (ORDER BY x) = 1`,
		`SELECT * FROM t, u QUALIFY row_number() OVER (ORDER BY x) = 1`,
		`SELECT a FROM t GROUP BY a CONNECT BY PRIOR id = pid`,
		`SELECT a FROM t CONNECT BY NOCYCLE PRIOR id = pid`,
		`SELECT CONNECT_BY_ROOT n FROM t CONNECT BY PRIOR id = pid`,
		`SELECT PRIOR n FROM t CONNECT BY PRIOR id = pid`,
		`SELECT SYS_CONNECT_BY_PATH(n, '/') FROM t CONNECT BY PRIOR id = pid`,
		`SELECT CONNECT_BY_ISLEAF FROM t CONNECT BY PRIOR id = pid`,
		`SELECT a FROM t CONNECT BY PRIOR id = pid ORDER SIBLINGS BY a`,
		`SELECT * EXCLUDE (a), b FROM t`,
		`SELECT * EXCEPT (a) FROM t`,
		`SELECT APPROXIMATE COUNT(x) FROM t`,
		`SELECT APPROXIMATE SUM(DISTINCT x) FROM t`,
	} {
		if tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectRedshift); err == nil {
			t.Errorf("%s: accepted as %q", sql, tree.SQL())
		}
	}
}

// Oracle writes START WITH / CONNECT BY before GROUP BY. The older order is
// still read, and written out in the engine's order.
func TestConnectByBeforeGroupBy(t *testing.T) {
	const want = `SELECT a FROM t CONNECT BY PRIOR a = b GROUP BY a`
	for _, sql := range []string{want, `SELECT a FROM t GROUP BY a CONNECT BY PRIOR a = b`} {
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectOracle)
		if err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		if got := tree.SQL(); got != want {
			t.Errorf("%s: got %q, want %q", sql, got, want)
		}
	}
}
