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

func TestSnowflakeRedshiftNamedRefusals(t *testing.T) {
	for _, tc := range []struct {
		from         keywords.SQLDialect
		sql, feature string
	}{
		{"snowflake", "SELECT id FROM t START WITH parent IS NULL CONNECT BY PRIOR id = parent", "CONNECT BY"},
		{"snowflake", "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE ALL BY NAME WHEN NOT MATCHED THEN INSERT ALL BY NAME", "ALL BY NAME"},
		{"snowflake", "SELECT {*} FROM t", "object"},
		{"snowflake", "SELECT {* EXCLUDE a} FROM t", "object"},
		{"snowflake", "SELECT OBJECT_CONSTRUCT(* EXCLUDE a) FROM t", "OBJECT_CONSTRUCT"},
		{"snowflake", "SELECT TRANSFORM(arr, x INT -> x + 1) FROM t", "lambda"},
		{"snowflake", "SELECT REDUCE(arr, 0, (acc INT, x INT) -> acc + x) FROM t", "lambda"},
		{"snowflake", "SELECT * FROM db..t", "database..table"},
		{"snowflake", "CREATE OR ALTER TABLE t (a INT)", "OR ALTER"},
		{"snowflake", "CREATE TABLE t USING TEMPLATE (SELECT * FROM src)", "USING TEMPLATE"},
		{"snowflake", "CREATE TABLE t (a INT WITH MASKING POLICY p USING (a, b), b INT)", "MASKING POLICY"},
		{"snowflake", "CREATE TABLE t (a INT WITH TAG (t = 'v'))", "WITH TAG"},
		{"snowflake", "CREATE TABLE t (a INT) WITH ROW ACCESS POLICY p ON (a)", "ROW ACCESS POLICY"},
		{"snowflake", "CREATE VIEW v WITH ROW ACCESS POLICY p ON (a) AS SELECT a FROM t", "ROW ACCESS POLICY"},
		{"snowflake", "CREATE VIEW v (a COMMENT 'hi') COPY GRANTS AS SELECT a FROM t", "column COMMENT"},
		{"snowflake", "ALTER TABLE t ADD COLUMN a INT, b INT", "ADD COLUMN"},
		{"snowflake", "ALTER TABLE t DROP CLUSTERING KEY", "DROP CLUSTERING KEY"},
		{"snowflake", "ALTER TABLE t SUSPEND RECLUSTER", "SUSPEND RECLUSTER"},
		{"snowflake", "ALTER TABLE t RESUME RECLUSTER", "RESUME RECLUSTER"},
		{"snowflake", "DESC RESULT 'abc'", "DESC RESULT"},
		{"snowflake", "COMMENT IF EXISTS ON TABLE t IS 'hi'", "COMMENT IF EXISTS"},
		{"snowflake", "SELECT * FROM SEMANTIC_VIEW(sales DIMENSIONS customers.region METRICS orders.total)", "SEMANTIC_VIEW"},
		{"snowflake", "SHOW TABLES ->> SELECT * FROM $1", "flow operator"},
		{"snowflake", "WITH p AS PROCEDURE () RETURNS INT LANGUAGE SQL AS $$ BEGIN RETURN 1; END; $$ CALL p()", "AS PROCEDURE"},
		{"redshift", "SELECT s.a[0].b FROM t", "SUPER"},
		{"redshift", "SELECT * FROM t, t.arr AS x AT i", "iteration AT"},
		{"redshift", "SELECT * FROM t, UNPIVOT t.o AS v AT k", "UNPIVOT"},
		{"redshift", "SELECT a INTO #tmp FROM t", "#temporary"},
		{"redshift", "INSERT INTO #t VALUES (1)", "#temporary"},
		{"redshift", "CREATE TABLE #tmp (id INT)", "#temporary"},
		{"redshift", "DELETE FROM #t", "#temporary"},
		{"redshift", "DROP TABLE #t", "#temporary"},
		{"redshift", "UPDATE #t SET a=1", "#temporary"},
		{"redshift", "SELECT * FROM #tmp", "#temporary"},
		{"redshift", "SELECT a FROM t MINUS SELECT a FROM s", "MINUS"},
		{"redshift", "MERGE INTO t USING s ON t.id = s.id REMOVE DUPLICATES", "REMOVE DUPLICATES"},
		{"redshift", "SELECT APPROXIMATE PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY a) FROM t", "APPROXIMATE PERCENTILE_DISC"},
		{"redshift", "ALTER TABLE t ALTER COLUMN a ENCODE zstd", "ENCODE"},
		{"redshift", "ALTER TABLE t ADD PARTITION (dt = '2025-01-01') LOCATION 's3://bucket/path'", "ADD PARTITION"},
		{"redshift", "ALTER TABLE t ROW LEVEL SECURITY ON", "ROW LEVEL SECURITY"},
		{"redshift", "CREATE RLS POLICY p WITH (a INT) USING (a = 1)", "CREATE RLS"},
		{"redshift", "ATTACH RLS POLICY p ON t TO ROLE r", "ATTACH RLS"},
		{"redshift", "CREATE MASKING POLICY p WITH (a INT) USING (a + 1)", "CREATE MASKING"},
		{"redshift", "ATTACH MASKING POLICY p ON t (a) TO ROLE r", "ATTACH MASKING"},
		{"redshift", "CREATE DATASHARE ds SET PUBLICACCESSIBLE TRUE", "CREATE DATASHARE"},
		{"redshift", "ALTER DATASHARE ds ADD TABLE public.t", "ALTER DATASHARE"},
		{"redshift", "DROP DATASHARE ds", "DROP DATASHARE"},
		{"redshift", "CREATE GROUP g WITH USER u", "CREATE GROUP"},
		{"redshift", "DETACH RLS POLICY p ON TABLE t, u FROM bob, ROLE r, PUBLIC", "DETACH RLS POLICY"},
		{"redshift", "DETACH MASKING POLICY p ON t (a) FROM ROLE r", "DETACH MASKING POLICY"},
		{"redshift", "ALTER DATASHARE d ADD FUNCTION f(int)", "ALTER DATASHARE"},
		{"redshift", "GRANT USAGE ON DATASHARE d TO ACCOUNT '123' VIA DATA CATALOG", "GRANT DATASHARE"},
		{"redshift", "CREATE GROUP g", "CREATE GROUP"},
		{"snowflake", "CREATE TABLE t (a INT MASKING POLICY p)", "MASKING POLICY"},
		{"snowflake", "CREATE TABLE t (a INT) WITH TAG (k = 'v')", "TAG"},
		{"snowflake", "CREATE VIEW v (a MASKING POLICY p) AS SELECT a FROM t", "MASKING POLICY"},
		{"snowflake", "CREATE VIEW v TAG (k = 'v') AS SELECT a FROM t", "TAG"},
		{"snowflake", "WITH p AS PROCEDURE () RETURNS FLOAT LANGUAGE JAVASCRIPT AS $$ return 1; $$ CALL p()", "AS PROCEDURE"},
		{"redshift", "CANCEL 123", "CANCEL"},
		{"redshift", "USE db", "USE"},
	} {
		for _, to := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectBigQuery} {
			out, err := transpiler.Transpile(tc.sql, tc.from, to)
			if out != "" || err == nil || !strings.Contains(err.Error(), tc.feature) {
				t.Errorf("%s to %s: got %q, %v, want refusal naming %s", tc.sql, to, out, err, tc.feature)
			}
		}
	}
}

func TestWarehouseHierarchyRefusals(t *testing.T) {
	const tail = " FROM t START WITH parent IS NULL CONNECT BY PRIOR id = parent"
	for _, from := range []keywords.SQLDialect{"oracle", "mariadb"} {
		for _, to := range []keywords.SQLDialect{"snowflake", "redshift"} {
			for _, tc := range []struct{ sql, feature string }{
				{"SELECT CONNECT_BY_ISLEAF" + tail, "CONNECT_BY_ISLEAF"},
				{"SELECT connect_by_iscycle" + tail, "CONNECT_BY_ISCYCLE"},
				{"SELECT id FROM t CONNECT BY NOCYCLE PRIOR id = parent", "NOCYCLE"},
			} {
				out, err := transpiler.Transpile(tc.sql, from, to)
				var refusal *transpiler.UnsupportedConstructError
				if out != "" || !errors.As(err, &refusal) || refusal.Output || refusal.Target != to || !strings.Contains(refusal.Construct, tc.feature) {
					t.Errorf("%s to %s: %s: got %q, %v", from, to, tc.sql, out, err)
				}
			}
			for _, sql := range []string{"SELECT id" + tail, "SELECT t.CONNECT_BY_ISLEAF" + tail, "SELECT CONNECT_BY_ISCYCLE FROM t", "SELECT (SELECT CONNECT_BY_ISLEAF FROM u)" + tail} {
				if _, err := transpiler.Transpile(sql, from, to); err != nil {
					t.Errorf("%s to %s: %s: %v", from, to, sql, err)
				}
			}
		}
	}
}

// A CONNECT BY query keeps FROM DUAL for Snowflake, which has no
// hierarchical query without a FROM clause.
func TestOracleRowGeneratorToSnowflake(t *testing.T) {
	const sql = "SELECT LEVEL FROM dual CONNECT BY LEVEL < 5"
	out, err := transpiler.Transpile(sql, keywords.DialectOracle, keywords.DialectSnowflake)
	if err != nil || out != sql {
		t.Errorf("got %q, %v; want %q", out, err, sql)
	}
}
