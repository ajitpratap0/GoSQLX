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

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestHoldsTargetWord(t *testing.T) {
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
		want     bool
	}{
		{"SELECT id, name FROM users WHERE id = 1", dPostgres, dMySQL, false},
		{"SELECT a FROM t GROUP  BY a ORDER\nBY a", dPostgres, dMySQL, false},
		{"SELECT t.order BY FROM t", dPostgres, dMySQL, true},
		{"SELECT t. group by1 FROM t", dPostgres, dMySQL, true},
		{"SELECT a AS Rank FROM t", dPostgres, dMySQL, true},
		{"SELECT ranks, my_rank, rank2 FROM t", dPostgres, dMySQL, false},
		{"SELECT a AS rank", dPostgres, dSQLite, false},
		{"SELECT _id FROM t", dPostgres, dOracle, true},
		{"SELECT _id FROM t", dPostgres, dSQLServer, false},
		{"SELECT user FROM t", dMySQL, dSQLServer, true},
		{"SELECT user FROM t", dPostgres, dSQLServer, false},
	}
	for _, c := range cases {
		if got := holdsTargetWord(c.sql, c.from, c.to); got != c.want {
			t.Errorf("%s: %s to %s: got %v, want %v", c.sql, c.from, c.to, got, c.want)
		}
	}
}
