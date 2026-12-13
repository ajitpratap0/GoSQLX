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

package transpiler_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// Every transpile refusal is an *UnsupportedConstructError whose Target and
// message name the actual target dialect (mariadb, not mysql).
func TestEveryRefusalIsUnsupportedConstructError(t *testing.T) {
	cases := []struct {
		name     string
		from, to keywords.SQLDialect
		sql      string
	}{
		{"oracle WITH FUNCTION", keywords.DialectOracle, keywords.DialectPostgreSQL,
			"WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END;\nSELECT f(1) FROM dual"},
		{"pg distance operator", keywords.DialectPostgreSQL, keywords.DialectMariaDB, "SELECT a <=> b FROM t"},
		{"static member call", keywords.DialectSQLServer, keywords.DialectPostgreSQL, "SELECT geography::Point(1, 2, 4326)"},
		{"|| on arrays", keywords.DialectPostgreSQL, keywords.DialectSQLServer, "SELECT ARRAY[1] || ARRAY[2]"},
		{"|| on JSON to mariadb", keywords.DialectPostgreSQL, keywords.DialectMariaDB, "SELECT a FROM t WHERE (data || '{}'::jsonb) IS NOT NULL"},
		{"ILIKE ANY", keywords.DialectPostgreSQL, keywords.DialectMariaDB, "SELECT a FROM t WHERE a ILIKE ANY (ARRAY['x'])"},
		{"IN (VALUES)", keywords.DialectPostgreSQL, keywords.DialectMariaDB, "SELECT a FROM t WHERE a IN (VALUES (1), (2))"},
		{"INTO OUTFILE", keywords.DialectMySQL, keywords.DialectClickHouse, "SELECT a FROM t INTO OUTFILE '/tmp/x'"},
		{"FROM t *", keywords.DialectPostgreSQL, keywords.DialectMariaDB, "SELECT a FROM t *"},
		{"FOR PATH", keywords.DialectSQLServer, keywords.DialectPostgreSQL, "SELECT a FROM Person FOR PATH"},
		{"PG array to MySQL", keywords.DialectPostgreSQL, keywords.DialectMySQL, "SELECT ARRAY[1, 2]"},
		{"GO batch", keywords.DialectSQLServer, keywords.DialectMariaDB, "SELECT 1\nGO\nSELECT 2"},
		{"INSERT OR REPLACE", keywords.DialectSQLite, keywords.DialectMariaDB, "INSERT OR REPLACE INTO t (a) VALUES (1)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := transpiler.Transpile(tc.sql, tc.from, tc.to)
			if err == nil {
				t.Fatalf("expected a refusal, got %q", out)
			}
			var uc *transpiler.UnsupportedConstructError
			if !errors.As(err, &uc) {
				t.Fatalf("error %T (%v) is not an *UnsupportedConstructError", err, err)
			}
			if uc.Target != tc.to {
				t.Errorf("Target = %q, want %q (%v)", uc.Target, tc.to, err)
			}
			if !strings.Contains(err.Error(), string(tc.to)) {
				t.Errorf("message does not name %s: %v", tc.to, err)
			}
			if tc.to == keywords.DialectMariaDB && strings.Contains(strings.ToLower(err.Error()), "mysql") {
				t.Errorf("message names mysql for a mariadb target: %v", err)
			}
		})
	}
	// MySQL and MariaDB share INTO OUTFILE; FROM t * and FOR PATH stay in
	// their own dialect.
	for _, ok := range []struct {
		from, to keywords.SQLDialect
		sql      string
	}{
		{keywords.DialectMySQL, keywords.DialectMariaDB, "SELECT a FROM t INTO OUTFILE '/tmp/x'"},
		{keywords.DialectPostgreSQL, keywords.DialectPostgreSQL, "SELECT a FROM t *"},
		{keywords.DialectSQLServer, keywords.DialectSQLServer, "SELECT a FROM Person FOR PATH"},
	} {
		if _, err := transpiler.Transpile(ok.sql, ok.from, ok.to); err != nil {
			t.Errorf("%s -> %s %q: %v", ok.from, ok.to, ok.sql, err)
		}
	}
}
