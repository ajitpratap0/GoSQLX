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

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
)

// TestOracleTableAliasNeverAS: Oracle rejects AS before every table alias
// (ORA-03048), including the alias after PIVOT, UNPIVOT and MATCH_RECOGNIZE,
// so Oracle output never writes it. Other dialects keep the conventional AS.
func TestOracleTableAliasNeverAS(t *testing.T) {
	cases := []struct {
		name, dialect, in, want string
	}{
		{"plain alias", "oracle", "SELECT x.a FROM t AS x", "SELECT x.a FROM t x"},
		{"derived table", "oracle", "SELECT s.a FROM (SELECT a FROM t) AS s", "SELECT s.a FROM (SELECT a FROM t) s"},
		{"alias named pivot", "oracle", "SELECT * FROM t AS pivot", `SELECT * FROM t "PIVOT"`},
		{"pivot clause alias", "oracle", "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) p", "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) p"},
		{"unpivot clause alias", "oracle", "SELECT * FROM t UNPIVOT (v FOR k IN (a, b)) u", "SELECT * FROM t UNPIVOT (v FOR k IN (a, b)) u"},
		{"pivot clause alias named qualify", "oracle", "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) qualify", `SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) "QUALIFY"`},
		{"match_recognize alias", "oracle",
			"SELECT * FROM t MATCH_RECOGNIZE (PARTITION BY a ORDER BY b MEASURES FIRST(b) AS fb PATTERN (x+) DEFINE x AS b > 0) mr",
			"SELECT * FROM t MATCH_RECOGNIZE (PARTITION BY a ORDER BY b MEASURES FIRST(b) AS fb PATTERN (x+) DEFINE x AS b > 0) mr"},
		{"dialect name casing", "Oracle", "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) p", "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) p"},
		{"snowflake keeps AS", "snowflake", "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) p", "SELECT * FROM t PIVOT (SUM(a) FOR b IN (1, 2)) AS p"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := formatter.New(formatter.Options{Dialect: tc.dialect, Compact: true, Uppercase: true}).Format(tc.in)
			if err != nil {
				t.Fatalf("Format(%q): %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("Format(%q)\n got: %s\nwant: %s", tc.in, got, tc.want)
			}
		})
	}
}
