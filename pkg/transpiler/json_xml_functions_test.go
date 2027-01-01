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

func TestJSONXMLRefusals(t *testing.T) {
	for _, tc := range []struct {
		from      keywords.SQLDialect
		sql, form string
	}{
		{dPostgres, `SELECT x IS NOT DOCUMENT FROM t`, "IS DOCUMENT"},
		{dPostgres, `SELECT xmlpi(NAME x, 'a')`, "XMLPI"},
		{dPostgres, `SELECT xmlparse(CONTENT x STRIP WHITESPACE)`, "XMLPARSE"},
		{dOracle, `SELECT XMLROOT(x, VERSION '1.0') FROM dual`, "XMLROOT"},
		{dOracle, `SELECT XMLSERIALIZE(CONTENT x AS CLOB INDENT SIZE = 2) FROM t`, "XMLSERIALIZE"},
		{dOracle, `SELECT TO_NUMBER(x DEFAULT 0 ON CONVERSION ERROR) FROM t`, "CONVERSION ERROR"},
		{dOracle, `SELECT VALIDATE_CONVERSION(x AS NUMBER) FROM t`, "VALIDATE_CONVERSION"},
		{dPostgres, `SELECT * FROM JSON_TABLE(d, '$' AS root COLUMNS (i FOR ORDINALITY)) jt`, "JSON_TABLE"},
		{dOracle, `SELECT * FROM JSON_TABLE(d FORMAT JSON, '$' COLUMNS (a NUMBER PATH '$.a')) jt`, "JSON_TABLE"},
		{dPostgres, `SELECT json_query(js, '$' OMIT QUOTES)`, "JSON_QUERY"},
		{dPostgres, `SELECT json_exists(js, '$' PASSING a AS x)`, "PASSING"},
		{dPostgres, `SELECT json_array(SELECT a FROM t)`, "JSON_ARRAY"},
		{dPostgres, `SELECT json_scalar(1)`, "JSON_SCALAR"},
		{dPostgres, `SELECT JSON_OBJECT('x': x FORMAT JSON ENCODING UTF8) FROM t`, "FORMAT JSON"},
		{dPostgres, `SELECT json_object('k': a FORMAT JSON)`, "FORMAT JSON"},
		{dOracle, `SELECT JSON_ARRAY(a FORMAT JSON,b)`, "JSON_ARRAY"},
		{dSQLServer, `SELECT * FROM OPENJSON(@j) WITH (a nvarchar(50) COLLATE Latin1_General_BIN2 '$.a')`, "OPENJSON"},
		{dSQLServer, `SELECT JSON_ARRAYAGG(a NULL ON NULL)`, "JSON_ARRAYAGG"},
		{dSQLServer, `SELECT JSON_VALUE(c,'$' RETURNING int)`, "JSON_VALUE"},
		{dMySQL, `SELECT JSON_VALUE(c,'$' RETURNING SIGNED ERROR ON ERROR)`, "JSON_VALUE"},
	} {
		for _, to := range []keywords.SQLDialect{dBigQuery, dRedshift, dSQLite} {
			out, err := Transpile(tc.sql, tc.from, to)
			if out != "" || err == nil || !strings.Contains(strings.ToUpper(err.Error()), tc.form) {
				t.Errorf("%s -> %s %s: got %q, %v", tc.from, to, tc.sql, out, err)
			}
		}
	}
}
