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

package fingerprint

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestNormalizeTokenShapesStayStable pins the normal form of inputs whose
// tokenization became dialect-accurate in v1.19 (nested comments, new
// operators, quoted variables, the MySQL "--" rule, generic prefixed
// literals). Stored fingerprints must not change, so the fingerprinter keeps
// the token shapes of the earlier releases (tokenizer.LegacyLexing). The
// expectations are the outputs of v1.18.
func TestNormalizeTokenShapesStayStable(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
		want    string
	}{
		{keywords.DialectPostgreSQL, "SELECT 1 FROM docs WHERE data @? '$.a'", "SELECT ? FROM docs WHERE data @ ? ?"},
		{keywords.DialectPostgreSQL, "SELECT a !~~ b FROM t", "SELECT a !~ ~ b FROM t"},
		{keywords.DialectPostgreSQL, "SELECT a !~~* b FROM t", "SELECT a !~ ~* b FROM t"},
		{keywords.DialectPostgreSQL, "SELECT a <#> b FROM v", "SELECT a < #> b FROM v"},
		{keywords.DialectPostgreSQL, "SELECT a FROM t WHERE c <<= d", "SELECT a FROM t WHERE c << = d"},
		{keywords.DialectPostgreSQL, "SELECT 1 /* a /* b */ FROM t", "SELECT ? FROM t"},
		{keywords.DialectSQLServer, "SELECT 1 WHERE a !< b", "SELECT ? WHERE a ! < b"},
		{keywords.DialectOracle, "SELECT 1 FROM dual WHERE a ^= b", "SELECT ? FROM dual WHERE a ^ = b"},
		{keywords.DialectOracle, `SELECT :"Bind" FROM dual`, `SELECT : "Bind" FROM dual`},
		{keywords.DialectMySQL, "SELECT 10--5", "SELECT ?"},
		{keywords.DialectMySQL, "SELECT a --c\nFROM t", "SELECT a FROM t"},
		{keywords.DialectMySQL, "SELECT @`weird var`, @'q', @a.b", "SELECT @ `weird var`, @ ?, @a.b"},
		{keywords.DialectMySQL, "SELECT 1 /*!50000 FROM t */", "SELECT ?"},
		{keywords.DialectGeneric, "SELECT N'a', X'ab', B'01'", "SELECT N ?, X ?, B ?"},
	}
	for _, tt := range tests {
		t.Run(string(tt.dialect)+"/"+tt.sql, func(t *testing.T) {
			got, err := NormalizeWithOptions(tt.sql, Options{Dialect: tt.dialect})
			if err != nil {
				t.Fatalf("NormalizeWithOptions(%q): %v", tt.sql, err)
			}
			if got != tt.want {
				t.Errorf("NormalizeWithOptions(%q) = %q, want %q", tt.sql, got, tt.want)
			}
		})
	}
}
