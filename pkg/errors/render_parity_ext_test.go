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

package errors_test

import (
	stderrors "errors"
	"fmt"
	"strings"
	"testing"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestRealErrorsRenderLikeOracle drives real lexical and syntax errors, from
// every dialect and entry point, through the tokenizer and parser and checks
// that each structured error in the returned chain renders exactly as the
// frozen pre-rewrite renderer (OracleErrorText) renders the same fields.
func TestRealErrorsRenderLikeOracle(t *testing.T) {
	valid := []string{
		"SELECT a, b FROM users WHERE id = 1 ORDER BY a",
		"SELECT u.name, COUNT(*) AS n FROM users u JOIN orders o ON o.user_id = u.id WHERE o.total > 10 GROUP BY u.name HAVING COUNT(*) > 1",
		"INSERT INTO t (a, b) VALUES (1, 'x'), (2, 'y')",
		"UPDATE t SET a = 1, b = 'two' WHERE id IN (1, 2, 3)",
		"DELETE FROM t WHERE a = 1 AND b < 2",
		"WITH c AS (SELECT 1 AS x) SELECT x FROM c UNION SELECT 2",
		"CREATE TABLE t (id INT PRIMARY KEY, name VARCHAR(20) NOT NULL)",
		"SELECT a,\n       b\nFROM t\nWHERE c = 'multi\nline' AND d > 5",
		"SELECT ROW_NUMBER() OVER (PARTITION BY a ORDER BY b) FROM t",
		"SELECT CASE WHEN a > 1 THEN 'x' ELSE 'y' END FROM t",
	}
	var inputs []string
	for _, q := range valid {
		// every prefix ending at a word boundary: truncation errors
		for i := 1; i < len(q); i++ {
			if q[i] == ' ' || q[i] == ',' || q[i] == '(' {
				inputs = append(inputs, q[:i])
			}
		}
		inputs = append(inputs,
			strings.Replace(q, "FROM", "FORM", 1),
			strings.Replace(q, "SELECT", "SELEC", 1),
			q+" 'unterminated",
			q+" /* open",
			strings.Replace(q, " a", " a, ,", 1),
			strings.Replace(q, "=", "= = ", 1),
			q+" `tick",
			q+" 12e",
			q+" \x01",
			q+" #",
		)
	}
	inputs = append(inputs, "SELECT 'a", "/*", "SELECT\n'x", "SELECT 1 +", "SELECT FROM", "FROM", "(((", "SELECT )")

	dialects := []keywords.SQLDialect{"", keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLServer, keywords.DialectOracle, keywords.DialectSQLite, keywords.DialectSnowflake, keywords.DialectClickHouse}

	checked := 0
	seen := map[string]bool{}
	for _, d := range dialects {
		for _, sql := range inputs {
			var errs []error
			if d == "" {
				_, e1 := gosqlx.Parse(sql)
				errs = append(errs, e1, gosqlx.Validate(sql))
			} else {
				_, e1 := gosqlx.ParseWithDialect(sql, d)
				errs = append(errs, e1)
			}
			for _, err := range errs {
				var se *goerrors.Error
				for stderrors.As(err, &se) {
					if got, want := se.Error(), goerrors.OracleErrorText(se); got != want {
						t.Fatalf("dialect %q sql %q: Error() differs from oracle:\n got: %q\nwant: %q", d, sql, got, want)
					}
					if se.HelpURL != fmt.Sprintf("https://github.com/ajitpratap0/GoSQLX/blob/main/docs/ERROR_CODES.md#%s", se.Code) {
						t.Fatalf("dialect %q sql %q: HelpURL %q", d, sql, se.HelpURL)
					}
					seen[string(d)+"\x00"+sql+"\x00"+se.Error()] = true
					checked++
					if se.Cause == nil {
						break
					}
					err = se.Cause
					se = nil
				}
			}
		}
	}
	if len(seen) < 200 {
		t.Fatalf("only %d distinct structured errors checked (%d total), want >= 200", len(seen), checked)
	}
	t.Logf("checked %d structured errors (%d distinct) across %d dialects", checked, len(seen), len(dialects))
}
