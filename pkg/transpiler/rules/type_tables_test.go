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

package rules

import (
	"strings"
	"testing"
)

// oldTypeEmit is the former typeEmit map, the oracle for the typeEmit
// switch. A deliberate change to a spelling must update both.
var oldTypeEmit = map[string][numTypeFamilies]string{
	//             postgres           mysql                sqlite     sqlserver         oracle           snowflake
	"int1":     {"SMALLINT", "TINYINT", "INTEGER", "SMALLINT", "NUMBER(3)", "SMALLINT"},
	"int2":     {"SMALLINT", "SMALLINT", "INTEGER", "SMALLINT", "NUMBER(5)", "SMALLINT"},
	"int4":     {"INTEGER", "INT", "INTEGER", "INT", "NUMBER(10)", "INTEGER"},
	"int8":     {"BIGINT", "BIGINT", "INTEGER", "BIGINT", "NUMBER(19)", "BIGINT"},
	"uint1":    {"SMALLINT", "TINYINT UNSIGNED", "INTEGER", "TINYINT", "NUMBER(3)", "SMALLINT"},
	"uint2":    {"INTEGER", "SMALLINT UNSIGNED", "INTEGER", "INT", "NUMBER(5)", "INTEGER"},
	"uint4":    {"BIGINT", "INT UNSIGNED", "INTEGER", "BIGINT", "NUMBER(10)", "BIGINT"},
	"uint8":    {"NUMERIC(20,0)", "BIGINT UNSIGNED", "INTEGER", "DECIMAL(20,0)", "NUMBER(20)", "NUMBER(20,0)"},
	"float4":   {"REAL", "FLOAT", "REAL", "REAL", "BINARY_FLOAT", "FLOAT"},
	"float8":   {"DOUBLE PRECISION", "DOUBLE", "REAL", "FLOAT", "BINARY_DOUBLE", "DOUBLE"},
	"text":     {"TEXT", "LONGTEXT", "TEXT", "NVARCHAR(MAX)", "CLOB", "VARCHAR"},
	"varchar":  {"VARCHAR(%s)", "VARCHAR(%s)", "VARCHAR(%s)", "", "VARCHAR2(%s)", "VARCHAR(%s)"},
	"nvarchar": {"VARCHAR(%s)", "VARCHAR(%s)", "VARCHAR(%s)", "", "NVARCHAR2(%s)", "VARCHAR(%s)"},
	"char":     {"CHAR(%s)", "CHAR(%s)", "CHAR(%s)", "", "CHAR(%s)", "CHAR(%s)"},
	"nchar":    {"CHAR(%s)", "CHAR(%s)", "CHAR(%s)", "", "NCHAR(%s)", "CHAR(%s)"},
	"datetime": {"TIMESTAMP", "DATETIME", "DATETIME", "DATETIME2", "TIMESTAMP", "TIMESTAMP_NTZ"},
	"date":     {"DATE", "DATE", "DATE", "DATE", "DATE", "DATE"},
	"uuid":     {"UUID", "CHAR(36)", "TEXT", "UNIQUEIDENTIFIER", "CHAR(36)", "VARCHAR(36)"},
	"bool":     {"BOOLEAN", "BOOLEAN", "INTEGER", "BIT", "NUMBER(1)", "BOOLEAN"},
}

// oldMySQLIntegerWidths is the former mysqlIntegerWidths map.
var oldMySQLIntegerWidths = map[string]struct{}{
	"TINYINT": {}, "SMALLINT": {}, "MEDIUMINT": {}, "INT": {}, "INTEGER": {}, "BIGINT": {},
}

// TestTypeTablesMatchMaps checks the type switches against the maps they
// replace.
func TestTypeTablesMatchMaps(t *testing.T) {
	probe := []string{"", "INT", "int", "integer", "BIGINTS", "varchar2", "string", "uint64", "MEDIUMINT", "Int"}
	for k := range oldTypeEmit {
		probe = append(probe, k, strings.ToUpper(k), k+"x", k[:len(k)-1])
	}
	for k := range oldMySQLIntegerWidths {
		probe = append(probe, k, strings.ToLower(k), k+"S", k[:len(k)-1])
	}
	for _, w := range probe {
		if got, want := typeEmit(w), oldTypeEmit[w]; got != want {
			t.Errorf("typeEmit(%q) = %q, want %q", w, got, want)
		}
		if _, want := oldMySQLIntegerWidths[w]; isMySQLIntegerWidthType(w) != want {
			t.Errorf("isMySQLIntegerWidthType(%q) = %v, want %v", w, !want, want)
		}
	}
}
