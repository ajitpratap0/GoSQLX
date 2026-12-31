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
	"os"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// TestVendorSyntaxPrefilter checks that vendorSyntaxNeeded never skips a
// statement in which checkVendorSyntax would have found something.
func TestVendorSyntaxPrefilter(t *testing.T) {
	for _, from := range []keywords.SQLDialect{dBigQuery, dClickHouse} {
		data, err := os.ReadFile("../formatter/testdata/vendor_guides/" + string(from) + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for sql := range strings.Lines(string(data)) {
			sql = strings.TrimSpace(sql)
			if sql == "" || strings.HasPrefix(sql, "-- ") {
				continue
			}
			tree, err := parser.ParseWithDialectKeepingExecutableComments(sql, from)
			if err != nil {
				t.Errorf("%s: %q: %v", from, sql, err)
				continue
			}
			for _, stmt := range tree.Statements {
				refusal := checkVendorSyntax(stmt, from, dMySQL)
				if refusal == nil {
					continue
				}
				found++
				if _, describe := stmt.(*ast.DescribeStatement); !describe && !vendorSyntaxNeeded(sql, from, dMySQL) {
					t.Errorf("%s: skipped %q, which gives: %v", from, sql, refusal)
				}
			}
		}
		if found < 10 {
			t.Errorf("%s: only %d statements with vendor syntax", from, found)
		}
	}
}
