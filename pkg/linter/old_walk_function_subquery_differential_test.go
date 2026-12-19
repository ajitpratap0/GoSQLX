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

package linter_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/naming"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/performance"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestOldWalkFunctionAndSubqueryDifferential pins L022 and L029, whose WHERE
// and non-WHERE visitors are built once per Check, to the implementations
// that built them per SELECT (old_walk_function_on_column_test.go and
// old_walk_subquery_can_be_join_test.go): identical violations, in the same
// order and with the same locations, for every corpus input in all 8 dialects.
func TestOldWalkFunctionAndSubqueryDifferential(t *testing.T) {
	cases := []lintCorpusInput{
		{"where-fn", "SELECT id FROM t WHERE year(created_at) = 2024 AND Lower(name) = 'x'"},
		{"having-fn", "SELECT d FROM t GROUP BY d HAVING UPPER(d) = 'A'"},
		{"nested-where", "SELECT * FROM a WHERE EXISTS (SELECT 1 FROM b WHERE TRIM(b.x) = a.x AND b.id IN (SELECT id FROM c WHERE date(c.t) = '2024-01-01'))"},
		{"cte-where", "WITH c AS (SELECT * FROM a WHERE month(t) = 1 AND id IN (SELECT id FROM b)) SELECT * FROM c WHERE EXISTS (SELECT 1 FROM c)"},
		{"derived", "SELECT * FROM (SELECT * FROM a WHERE abs(x) = 1 AND y IN (SELECT y FROM b)) d JOIN e ON d.id = e.id"},
		{"select-subquery", "SELECT (SELECT max(x) FROM b WHERE floor(b.v) = 2) FROM a WHERE id IN (SELECT id FROM b)"},
		{"not-in", "SELECT * FROM a WHERE id NOT IN (SELECT id FROM b) AND round(v) = 1"},
		{"paren-fn", "SELECT * FROM a WHERE (coalesce(x)) = 1 AND cast(x AS int) = 1"},
		{"multi", "SELECT * FROM a WHERE year(x) = 1; SELECT * FROM b WHERE EXISTS (SELECT 1)"},
		{"fallback", "SELECT users.id FROM users u JOIN orders ON"},
		{"empty", ""},
	}
	pairs := [][2]linter.Rule{
		{performance.NewFunctionOnColumnRule(), NewOldFunctionOnColumnRule()},
		{naming.NewSubqueryCanBeJoinRule(), NewOldSubqueryCanBeJoinRule()},
	}
	hits := make(map[string]int)
	multi := make(map[string]bool)
	for _, dialect := range nodeTestDialects {
		inputs := append(lintCorpusInputs(t, dialect, true), cases...)
		for _, input := range inputs {
			tree, parseErr := gosqlx.ParseWithDialect(input.sql, keywords.SQLDialect(dialect))
			for _, pair := range pairs {
				got, gotErr := pair[0].Check(linter.NewContext(input.sql, input.name).WithAST(tree, parseErr))
				want, wantErr := pair[1].Check(linter.NewContext(input.sql, input.name).WithAST(tree, parseErr))
				gotBytes, gotJSONErr := json.Marshal(got)
				wantBytes, wantJSONErr := json.Marshal(want)
				if gotJSONErr != nil || wantJSONErr != nil || !bytes.Equal(gotBytes, wantBytes) ||
					!reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotErr, wantErr) {
					t.Fatalf("%s/%s/%s: got %#v (%v), want %#v (%v)", dialect, input.name, pair[0].ID(), got, gotErr, want, wantErr)
				}
				hits[pair[0].ID()] += len(got)
				if len(got) >= 2 {
					multi[pair[0].ID()] = true
				}
			}
			if tree != nil {
				ast.ReleaseAST(tree)
			}
		}
	}
	for _, pair := range pairs {
		if id := pair[0].ID(); hits[id] == 0 || !multi[id] {
			t.Errorf("%s: hits=%d multi=%v, want both", id, hits[id], multi[id])
		}
	}
	t.Logf("hits=%v", hits)
}
