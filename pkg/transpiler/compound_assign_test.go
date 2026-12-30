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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// https://learn.microsoft.com/en-us/sql/t-sql/language-elements/compound-operators-transact-sql
func TestTranspileCompoundAssignment(t *testing.T) {
	cases := []struct {
		sql  string
		to   keywords.SQLDialect
		want string
	}{
		{"UPDATE t SET a += 1", "sqlserver", "UPDATE t SET a += 1"},
		{"UPDATE t SET a += 1", "postgresql", "UPDATE t SET a = a + (1)"},
		{"UPDATE t SET a -= 1 + 2, b *= 3, c /= 2, d %= 2", "mysql", "UPDATE t SET a = a - (1 + 2), b = b * (3), c = c / (2), d = d % (2)"},
		{"UPDATE t SET d %= 2", "oracle", "UPDATE t SET d = MOD(d, (2))"},
		{"UPDATE t SET a &= 1, b |= 2", "postgresql", "UPDATE t SET a = a & (1), b = b | (2)"},
		{"UPDATE t SET a ^= 1", "postgresql", "UPDATE t SET a = a # (1)"},
		{"UPDATE t SET a ^= 1", "mysql", "UPDATE t SET a = a ^ (1)"},
		{"UPDATE t SET a += 'x'", "mysql", "UPDATE t SET a = CONCAT(a, ('x'))"},
		{"UPDATE t SET a += 'x'", "postgresql", "UPDATE t SET a = a || ('x')"},
		{"UPDATE t SET [order] += 1", "mysql", "UPDATE t SET `order` = `order` + (1)"},
		{"MERGE INTO t USING s ON t.a = s.a WHEN MATCHED THEN UPDATE SET t.v += s.v;", "postgresql", "MERGE INTO t USING s ON t.a = s.a WHEN MATCHED THEN UPDATE SET v = t.v + (s.v)"},
		// A dot inside a delimited name does not split it.
		{"MERGE INTO t USING s ON t.a = s.a WHEN MATCHED THEN UPDATE SET t.[x.y] -= 1;", "oracle", `MERGE INTO t USING s ON (t.a = s.a) WHEN MATCHED THEN UPDATE SET t."x.y" = t."x.y" - (1)`},
	}
	for _, c := range cases {
		got, err := transpiler.Transpile(c.sql, "sqlserver", c.to)
		if err != nil || strings.TrimSuffix(got, ";") != strings.TrimSuffix(c.want, ";") {
			t.Errorf("%s: %s: got %q, %v; want %q", c.to, c.sql, got, err, c.want)
		}
	}
	for _, sql := range []string{"UPDATE t SET a ^= 1", "UPDATE t SET a |= 1", "UPDATE t SET a += 'x'"} {
		if out, err := transpiler.Transpile(sql, "sqlserver", "oracle"); err == nil {
			t.Errorf("oracle: %s: want a refusal, got %q", sql, out)
		}
	}
}

func TestFormatCompoundAssignment(t *testing.T) {
	for _, op := range []string{"+=", "-=", "*=", "/=", "%=", "&=", "^=", "|="} {
		sql := "UPDATE t SET a " + op + " 1"
		out, err := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), "sqlserver")
		if err != nil || strings.TrimSuffix(strings.Join(strings.Fields(out), " "), ";") != sql {
			t.Errorf("%s: got %q, %v", sql, out, err)
		}
		tree, err := gosqlx.ParseWithDialect(sql, "sqlserver")
		if err != nil {
			t.Fatal(err)
		}
		if got := tree.Statements[0].(interface{ SQL() string }).SQL(); got != sql {
			t.Errorf("SQL() = %q, want %q", got, sql)
		}
		// Other dialects have no compound assignment.
		for _, d := range []keywords.SQLDialect{"postgresql", "mysql"} {
			if _, err := gosqlx.ParseWithDialect(sql, d); err == nil {
				t.Errorf("%s: %s parsed", d, sql)
			}
		}
	}
	if _, err := gosqlx.ParseWithDialect("UPDATE t SET a + = 1", "sqlserver"); err == nil {
		t.Error("separated + = parsed")
	}
}
