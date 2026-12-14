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

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestParenthesizedValuesIsAQuery pins how MariaDB and MySQL read
// (VALUES ...) in an expression: a one-row table value constructor query
// (MariaDB 11.8 and MySQL 8.4 return 1 for SELECT (VALUES (1)) and
// SELECT (VALUES ROW(1))), except in ON DUPLICATE KEY UPDATE, where
// (VALUES(b)) is the function that names the new row (both engines set b to
// the inserted value). Other dialects keep main's reading.
func TestParenthesizedValuesIsAQuery(t *testing.T) {
	cases := []struct {
		sql      string
		dialect  keywords.SQLDialect
		subquery bool // true: a SubqueryExpression over *ast.Values
	}{
		{"SELECT (VALUES (1))", keywords.DialectMariaDB, true},
		{"SELECT (VALUES (1), (2) UNION VALUES (3))", keywords.DialectMariaDB, true},
		{"SELECT (VALUES ROW(1))", keywords.DialectMySQL, true},
		{"SELECT (VALUES(a) + 1)", keywords.DialectMariaDB, false},
		{"SELECT (VALUES (1))", keywords.DialectPostgreSQL, false},
		{"INSERT INTO t (a, b) VALUES (1, 5) ON DUPLICATE KEY UPDATE b = (VALUES(b))", keywords.DialectMariaDB, false},
		{"INSERT INTO t (a, b) VALUES (1, 5) ON DUPLICATE KEY UPDATE b = (VALUES(b))", keywords.DialectMySQL, false},
		// An empty row keeps v1.18.2's function reading, so these still parse.
		{"SELECT (VALUES()) FROM t", keywords.DialectMariaDB, false},
		{"SELECT (VALUES ())", keywords.DialectMariaDB, false},
		{"SELECT (VALUES(), (1)) FROM t", keywords.DialectMariaDB, false},
	}
	for _, tc := range cases {
		tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect)
		if err != nil {
			t.Errorf("%s %q: %v", tc.dialect, tc.sql, err)
			continue
		}
		var gotSub, gotFunc bool
		ast.Inspect(tree, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SubqueryExpression:
				if _, ok := x.Subquery.(*ast.Values); ok {
					gotSub = true
				}
				if op, ok := x.Subquery.(*ast.SetOperation); ok {
					if _, ok := op.Left.(*ast.Values); ok {
						gotSub = true
					}
				}
			case *ast.FunctionCall:
				if x.Name == "VALUES" {
					gotFunc = true
				}
			}
			return true
		})
		if gotSub != tc.subquery || (!tc.subquery && !gotFunc && tc.sql != "SELECT (VALUES (1))") {
			t.Errorf("%s %q: VALUES subquery=%v function=%v; want subquery=%v", tc.dialect, tc.sql, gotSub, gotFunc, tc.subquery)
		}
	}
}
