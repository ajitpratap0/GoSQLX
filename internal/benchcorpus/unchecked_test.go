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

package benchcorpus_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/benchcorpus"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestCorpusStatementsAreChecked requires that validate reports no statement
// of the corpus as unchecked except procedural code: each is ordinary SQL of
// its dialect, so the parser must know its form (pkg/sql/parser/
// utility_check.go).
func TestCorpusStatementsAreChecked(t *testing.T) {
	set, err := benchcorpus.Default()
	if err != nil {
		t.Fatal(err)
	}
	byDialect := map[string][]benchcorpus.Statement{}
	for _, s := range set.All() {
		byDialect[s.Dialect] = append(byDialect[s.Dialect], s)
	}
	for dialect, stmts := range byDialect {
		t.Run(dialect, func(t *testing.T) {
			for _, s := range stmts {
				tree, err := gosqlx.ParseWithDialect(s.SQL, keywords.SQLDialect(dialect))
				if err != nil {
					continue // covered by the corpus parse tests
				}
				for _, u := range tree.UncheckedStatements() {
					if !u.Procedural {
						t.Errorf("%s #%d: %s is not checked: %.900s", s.File, s.Index, u.Kind, s.SQL)
					}
				}
			}
		})
	}
}
