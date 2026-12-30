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
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// Clauses Redshift documents must reach it; engine-only ones are refused.
func TestTranspileRedshiftClauses(t *testing.T) {
	for _, tc := range []struct {
		from keywords.SQLDialect
		sql  string
	}{
		{keywords.DialectSnowflake, `SELECT a FROM t x QUALIFY row_number() OVER (ORDER BY a) = 1`},
		{keywords.DialectSnowflake, `SELECT a, sum(b) FROM t GROUP BY ALL`},
		{keywords.DialectSnowflake, `SELECT * EXCLUDE (a) FROM t`},
		{keywords.DialectOracle, `SELECT a FROM t START WITH id = 1 CONNECT BY PRIOR id = pid`},
	} {
		out, err := transpiler.Transpile(tc.sql, tc.from, keywords.DialectRedshift)
		if err != nil || out != tc.sql {
			t.Errorf("%s: got %q, %v", tc.sql, out, err)
		}
	}
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		sql      string
	}{
		{keywords.DialectSnowflake, keywords.DialectRedshift, `SELECT a FROM t QUALIFY row_number() OVER (ORDER BY a) = 1`},
		{keywords.DialectOracle, keywords.DialectRedshift, `SELECT CONNECT_BY_ROOT a FROM t CONNECT BY PRIOR id = pid`},
		{keywords.DialectRedshift, keywords.DialectSnowflake, `SELECT APPROXIMATE COUNT(DISTINCT a) FROM t`},
		{keywords.DialectRedshift, keywords.DialectBigQuery, `SELECT APPROXIMATE COUNT(DISTINCT a) FROM t`},
	} {
		if out, err := transpiler.Transpile(tc.sql, tc.from, tc.to); err == nil {
			t.Errorf("%s to %s: got %q, want a refusal", tc.sql, tc.to, out)
		}
	}
}
