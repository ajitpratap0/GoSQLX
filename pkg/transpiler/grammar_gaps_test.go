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
		{`SELECT ARRAY_AGG(x IGNORE NULLS) FROM t`, bq, sf, "aggregate IGNORE NULLS"},
		{`SELECT ARRAY_AGG(x ORDER BY y LIMIT 10) FROM t`, bq, pg, "aggregate LIMIT"},
		{`SELECT ANY_VALUE(x HAVING MAX y) FROM t`, bq, pg, "aggregate HAVING MAX"},
		{`MERGE t USING s ON t.a = s.a WHEN NOT MATCHED THEN INSERT ROW`, bq, ms, "INSERT ROW"},
		{`SELECT CAST(a AS STRING FORMAT 'YYYY') FROM t`, bq, pg, "FORMAT"},
		{`SELECT * FROM ML.PREDICT(MODEL d.m, TABLE d.t)`, bq, pg, "MODEL / TABLE"},
		{`SELECT * FROM t FOR SYSTEM_TIME AS OF TIMESTAMP '2024-01-01'`, bq, pg, "FOR SYSTEM_TIME"},
		// Round 2: BigQuery scripting and DDL, MariaDB top-level compound
		// statements and sql_mode=ORACLE routines, Oracle labelled blocks.
		{`BEGIN SELECT 1; EXCEPTION WHEN ERROR THEN SELECT 2; END`, bq, ms, "BEGIN"},
		{`IF x > 1 THEN SELECT 1; END IF`, bq, mar, "IF"},
		{`LOOP SELECT 1; END LOOP`, bq, sf, "LOOP"},
		{`outer_loop: LOOP LEAVE outer_loop; END LOOP outer_loop`, bq, pg, "LOOP"},
		{`WHILE x < 5 DO SET x = x + 1; END WHILE`, bq, my, "WHILE"},
		{`REPEAT SET x = x + 1; UNTIL x > 5 END REPEAT`, bq, mar, "REPEAT"},
		{`FOR r IN (SELECT 1 AS a) DO SELECT r.a; END FOR`, bq, ora, "FOR"},
		{`CASE WHEN x = 1 THEN SELECT 1; END CASE`, bq, pg, "CASE"},
		{`RAISE USING MESSAGE = 'boom'`, bq, pg, "RAISE"},
		{`RETURN`, bq, ms, "RETURN"},
		{`IF 1 THEN SELECT 1; END IF`, mar, my, "IF"},
		{`FOR i IN 1..3 DO SELECT i; END FOR`, mar, my, "FOR"},
		{`CREATE FUNCTION f(a IN INT) RETURN INT AS BEGIN RETURN a; END`, mar, ora, "CREATE FUNCTION"},
		{`CREATE PACKAGE pkg AS FUNCTION f RETURN INT; END`, mar, ora, "CREATE PACKAGE"},
		{`<<outer>> BEGIN NULL; END outer`, ora, pg, "BEGIN"},
		{`<<outer>> DECLARE x NUMBER := 1; BEGIN NULL; END outer`, ora, ms, "DECLARE"},
		{`CREATE TABLE d.t (a INT64) OPTIONS(description = 'x')`, bq, pg, "OPTIONS"},
		{`CREATE TABLE d.t (a INT64 OPTIONS(description = 'x'))`, bq, sf, "OPTIONS"},
		{`CREATE TABLE d.t (ts TIMESTAMP) PARTITION BY DATE(ts)`, bq, my, "PARTITION BY expression"},
		{`CREATE TABLE d.t (a INT64) CLUSTER BY a`, bq, sf, "CLUSTER BY"},
		{`CREATE TABLE d.t (a ARRAY<INT64>)`, bq, pg, "ARRAY<...>"},
		{`CREATE VIEW d.v OPTIONS(description = 'v') AS SELECT 1 AS a`, bq, pg, "OPTIONS"},
		{`CREATE MATERIALIZED VIEW d.mv OPTIONS(enable_refresh = true) AS SELECT 1 AS a`, bq, ora, "OPTIONS"},
		{`ALTER TABLE d.t SET OPTIONS(description = 'y')`, bq, sf, "OPTIONS"},
		{`ALTER TABLE d.t ADD COLUMN c INT64 OPTIONS(description = 'c')`, bq, pg, "OPTIONS"},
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
