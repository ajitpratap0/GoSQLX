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
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestTranspileGrammarGapForms pins the transpile behaviour of the forms
// added for #1048: in their own dialect they are kept, and a target that
// has no equivalent refuses them by name (from the source tree, not by
// re-parsing the output).
func TestTranspileGrammarGapForms(t *testing.T) {
	const bq = keywords.DialectBigQuery
	cases := []struct {
		sql       string
		from, to  keywords.SQLDialect
		construct string
	}{
		{`SELECT TIME_FORMAT('10:00:00', '%H') AS t`, my, pg, "TIME_FORMAT"},
		{`SELECT TIME_FORMAT('10:00:00', '%H') AS t`, mar, ms, "TIME_FORMAT"},
		{`SELECT _binary 0x41`, my, pg, "introducer"},
		{`SELECT _latin1 X'41'`, mar, ora, "introducer"},
		{`SELECT * LIKE 'ab%' FROM t`, ch, pg, "column matcher"},
		{`SELECT * EXCEPT STRICT (x) FROM t`, ch, sf, "column matcher"},
		{`SELECT * APPLY toString FROM t`, ch, my, "column matcher"},
		{`SELECT country, yr, s FROM t MODEL PARTITION BY (country) DIMENSION BY (yr) MEASURES (s) RULES (s[2001] = s[2000])`, ora, pg, "MODEL"},
		{`SELECT AS STRUCT 1 AS a, 2 AS b`, bq, pg, "AS STRUCT"},
		{`SELECT ARRAY_AGG(x IGNORE NULLS) FROM t`, bq, sf, "aggregate clause"},
		{`SELECT ARRAY_AGG(x ORDER BY y LIMIT 10) FROM t`, bq, pg, "aggregate clause"},
		{`SELECT ANY_VALUE(x HAVING MAX y) FROM t`, bq, pg, "aggregate clause"},
		{`MERGE t USING s ON t.a = s.a WHEN NOT MATCHED THEN INSERT ROW`, bq, ms, "INSERT ROW"},
		{`SELECT CAST(a AS STRING FORMAT 'YYYY') FROM t`, bq, pg, "FORMAT"},
		{`SELECT * FROM ML.PREDICT(MODEL d.m, TABLE d.t)`, bq, pg, "MODEL / TABLE"},
		{`SELECT * FROM t FOR SYSTEM_TIME AS OF TIMESTAMP '2024-01-01'`, bq, pg, "FOR SYSTEM_TIME"},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			if _, err := Transpile(tc.sql, tc.from, tc.from); err != nil {
				t.Fatalf("same dialect: %v", err)
			}
			out, err := Transpile(tc.sql, tc.from, tc.to)
			var uc *UnsupportedConstructError
			if !errors.As(err, &uc) {
				t.Fatalf("%s -> %s: want a refusal, got %q, %v", tc.from, tc.to, out, err)
			}
			if uc.Output || !strings.Contains(uc.Construct, tc.construct) {
				t.Fatalf("refusal names %q (output %v), want %q", uc.Construct, uc.Output, tc.construct)
			}
		})
	}
}
