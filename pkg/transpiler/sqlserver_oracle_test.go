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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Include a target with no engine hazard table. A failed output re-parse
// alone would neither protect that target nor identify a discarded clause.
func TestSQLServerOracleRefusals(t *testing.T) {
	for _, tc := range []struct {
		from      keywords.SQLDialect
		sql, name string
	}{
		{"sqlserver", "MERGE TOP (10) INTO t WITH (HOLDLOCK) AS d USING s ON d.id = s.id WHEN MATCHED THEN UPDATE SET a = s.a;", "MERGE TOP"},
		{"sqlserver", "INSERT INTO t WITH (TABLOCK) SELECT a FROM s", "INSERT WITH"},
		{"sqlserver", "WITH XMLNAMESPACES ('u' AS ns) SELECT a FROM t FOR XML PATH('r')", "XMLNAMESPACES"},
		{"sqlserver", "SELECT * FROM OPENXML(@h, '/a', 1) WITH (a INT '@a')", "OPENXML"},
		{"sqlserver", "SELECT NEXT VALUE FOR s OVER (ORDER BY a) FROM t", "NEXT VALUE FOR"},
		{"sqlserver", "SELECT JSON_OBJECT('a': 1 ABSENT ON NULL)", "JSON_OBJECT"},
		{"sqlserver", "SELECT JSON_ARRAY(1, 2 NULL ON NULL)", "JSON_ARRAY"},
		{"sqlserver", "SELECT * FROM CHANGETABLE(CHANGES t, @v) AS c", "CHANGETABLE"},
		{"sqlserver", "WITH CHANGE_TRACKING_CONTEXT (@c) UPDATE t SET a = 1", "CHANGE_TRACKING_CONTEXT"},
		{"sqlserver", "UPDATE t SET a.WRITE('x', 0, 1)", ".WRITE"},
		{"sqlserver", "TRUNCATE TABLE t WITH (PARTITIONS (1, 3 TO 5))", "PARTITIONS"},
		{"sqlserver", "CREATE TABLE t (a INT, b VARCHAR(MAX)) ON fg TEXTIMAGE_ON fg WITH (DATA_COMPRESSION = PAGE)", "TEXTIMAGE_ON"},
		{"sqlserver", "CREATE FULLTEXT INDEX ON t (a LANGUAGE 1033) KEY INDEX pk ON ft", "FULLTEXT"},
		{"sqlserver", "ALTER TABLE t DROP CONSTRAINT c, COLUMN d", "DROP CONSTRAINT"},
		{"sqlserver", "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY CERTIFICATE cert", "CREATE SYMMETRIC KEY"},
		{"sqlserver", "OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE cert", "OPEN SYMMETRIC KEY"},
		{"sqlserver", "CLOSE SYMMETRIC KEY k", "CLOSE SYMMETRIC KEY"},
		{"sqlserver", "SEND ON CONVERSATION @h MESSAGE TYPE m (@body)", "SEND ON CONVERSATION"},
		{"sqlserver", "RECEIVE TOP (1) conversation_handle, message_body FROM q", "RECEIVE"},
		{"sqlserver", "CREATE VECTOR INDEX vi ON t (v) WITH (METRIC = 'cosine', TYPE = 'DiskANN')", "VECTOR INDEX"},
		{"sqlserver", "SELECT * FROM VECTOR_SEARCH(TABLE = t AS x, COLUMN = v, SIMILAR_TO = @v, METRIC = 'cosine', TOP_N = 5) AS r", "VECTOR_SEARCH"},
		{"oracle", "SELECT CAST(a AS NUMBER DEFAULT 0 ON CONVERSION ERROR) FROM t", "CONVERSION ERROR"},
		{"oracle", "SELECT CURSOR(SELECT a FROM t) FROM dual", "CURSOR"},
		{"oracle", "SELECT 1.5f FROM dual", "BINARY_FLOAT"},
		{"oracle", "SELECT 1.5d FROM dual", "BINARY_DOUBLE"},
		{"oracle", "SELECT INTERVAL '1' YEAR(2) TO MONTH FROM dual", "INTERVAL YEAR"},
		{"oracle", "SELECT * FROM t WHERE a MEMBER OF b", "MEMBER OF"},
		{"oracle", "SELECT * FROM t WHERE a SUBMULTISET OF b", "SUBMULTISET"},
		{"oracle", "SELECT * FROM t WHERE a IS OF (TYPE ty)", "IS OF"},
		{"oracle", "SELECT * FROM t WHERE a IS A SET", "IS A SET"},
		{"oracle", "SELECT * FROM t WHERE a IS EMPTY", "IS EMPTY"},
		{"oracle", "SELECT a MULTISET UNION DISTINCT b FROM t", "MULTISET UNION"},
		{"oracle", "SELECT JSON_OBJECT(*) FROM t", "JSON_OBJECT"},
		{"oracle", "SELECT JSON_OBJECT(KEY 'a' VALUE a FORMAT JSON ABSENT ON NULL RETURNING CLOB STRICT WITH UNIQUE KEYS) FROM t", "JSON_OBJECT"},
		{"oracle", "SELECT JSON {'a' : 1} FROM dual", "JSON {"},
		{"oracle", "SELECT XMLAGG(XMLELEMENT(e, a) ORDER BY a).getClobVal() FROM t", "getClobVal"},
		{"oracle", "SELECT XMLQUERY('/a' PASSING x RETURNING CONTENT) FROM t", "XMLQUERY"},
		{"oracle", "SELECT * FROM t FETCH APPROX FIRST 5 ROWS ONLY", "FETCH APPROX"},
		{"oracle", "ALTER TABLE t DROP (a, b)", "ALTER TABLE DROP"},
		{"oracle", "CREATE TABLE t OF ty", "TABLE OF"},
		{"oracle", "CREATE TABLE t (a NUMBER) CLUSTER c (a)", "CLUSTER"},
		{"oracle", "CREATE INDEX i ON t (a) INDEXTYPE IS ctxsys.context", "INDEXTYPE IS"},
		{"oracle", "CREATE VECTOR INDEX vi ON t (v) ORGANIZATION INMEMORY NEIGHBOR GRAPH DISTANCE COSINE WITH TARGET ACCURACY 95", "VECTOR INDEX"},
		{"oracle", "CREATE JSON RELATIONAL DUALITY VIEW dv AS SELECT JSON {'_id' : t.id, 'a' : t.a} FROM t WITH INSERT UPDATE DELETE", "DUALITY VIEW"},
	} {
		for _, to := range []keywords.SQLDialect{keywords.DialectSQLite, keywords.DialectBigQuery} {
			out, err := Transpile(tc.sql, tc.from, to)
			if err == nil || out != "" || !strings.Contains(strings.ToUpper(err.Error()), strings.ToUpper(tc.name)) {
				t.Errorf("%s -> %s: %s: wanted %s refusal, got %q, %v", tc.from, to, tc.sql, tc.name, out, err)
			}
		}
	}
}
