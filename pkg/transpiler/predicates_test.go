// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package transpiler_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// TestTranspileRefusesEnginePredicates pins that engine-specific predicates
// are refused for a target without them instead of being copied verbatim.
func TestTranspileRefusesEnginePredicates(t *testing.T) {
	pg, my, ora, ch := keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectOracle, keywords.DialectClickHouse
	for _, tc := range []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"SELECT 1 WHERE a BETWEEN SYMMETRIC 5 AND 1", pg, my},
		{"SELECT 1 WHERE a IS JSON OBJECT", pg, my},
		{"SELECT 1 WHERE (a, b) OVERLAPS (c, d)", pg, keywords.DialectSQLServer},
		{"SELECT 1 WHERE a OPERATOR(pg_catalog.+) b", pg, my},
		{"SELECT 1 WHERE 'x' MEMBER OF ('[\"x\"]')", my, pg},
		{"SELECT 1 FROM t WHERE x IS NAN", ora, my},
		{"SELECT 1 FROM t WHERE x = ANY (1, 2, 3)", ora, pg},
		{"UPDATE t SET a = 1 WHERE CURRENT OF cur", pg, keywords.DialectSQLite},
		{"SELECT 1 FROM t WHERE a IN [1, 2, 3]", ch, pg},
		{"SELECT 1 FROM t WHERE a GLOBAL IN {p:Array(String)}", ch, my},
		{"SELECT 1 FROM t WHERE x IS JSON FORMAT JSON", ora, pg},
	} {
		if out, err := transpiler.Transpile(tc.sql, tc.from, tc.to); err == nil {
			t.Errorf("%s -> %s %q: want an error, got %q", tc.from, tc.to, tc.sql, out)
		} else if !strings.Contains(err.Error(), "cannot be transpiled") && !strings.Contains(err.Error(), "is not supported in") {
			t.Errorf("%s -> %s %q: unexpected error %v", tc.from, tc.to, tc.sql, err)
		}
	}
}

// TestTranspileKeepsSupportedEnginePredicates pins the targets that have the
// predicate, and that a dialect converted to itself is not checked.
func TestTranspileKeepsSupportedEnginePredicates(t *testing.T) {
	pg, my, ora, ch := keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectOracle, keywords.DialectClickHouse
	for _, tc := range []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{"SELECT 1 WHERE a BETWEEN SYMMETRIC 5 AND 1", pg, pg},
		{"SELECT 1 WHERE a BETWEEN SYMMETRIC 5 AND 1", pg, keywords.DialectGeneric},
		{"SELECT 1 WHERE a IS JSON OBJECT", pg, ora},
		{"SELECT 1 FROM t WHERE x IS NAN", ora, ora},
		{"SELECT 1 FROM t WHERE x = ANY (1, 2, 3)", ora, ora},
		{"UPDATE t SET a = 1 WHERE CURRENT OF cur", pg, ora},
		{"SELECT 1 WHERE 'x' MEMBER OF ('[\"x\"]')", my, my},
		{"SELECT 1 FROM t WHERE a IN [1, 2, 3]", ch, ch},
	} {
		if _, err := transpiler.Transpile(tc.sql, tc.from, tc.to); err != nil {
			t.Errorf("%s -> %s %q: %v", tc.from, tc.to, tc.sql, err)
		}
	}
}
