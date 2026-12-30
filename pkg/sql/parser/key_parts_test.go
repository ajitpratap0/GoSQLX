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
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestKeyPartLists checks that suffixes and functional parts stay on their
// own key part wherever the first one stands in the list.
func TestKeyPartLists(t *testing.T) {
	for _, tc := range []struct {
		parts, columns, suffixes string
		exprs                    int
		err                      string
	}{
		{parts: "a, b, c", columns: "a b c"},
		{parts: "a, b DESC, c", columns: "a b c", suffixes: "|DESC|"},
		{parts: "a(3), b, c(4) DESC", columns: "a b c", suffixes: "(3)||(4) DESC"},
		{parts: "a, (lower(b)), c", exprs: 3},
		{parts: "(lower(b)), a", exprs: 2},
		{parts: "a(3), (lower(b))", err: "without column prefix lengths or sort orders"},
		{parts: "(lower(b)), a DESC", err: "without column prefix lengths or sort orders"},
	} {
		t.Run(tc.parts, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect("CREATE TABLE t (a TEXT, b TEXT, c TEXT, INDEX i ("+tc.parts+"))", keywords.DialectMySQL)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("error %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			create, ok := tree.Statements[0].(*ast.CreateTableStatement)
			if !ok || len(create.Constraints) != 1 {
				t.Fatalf("got %T with %v", tree.Statements[0], tree.Statements[0])
			}
			c := create.Constraints[0]
			if got := strings.Join(c.Columns, " "); got != tc.columns {
				t.Errorf("columns %q, want %q", got, tc.columns)
			}
			if got := strings.Join(c.ColumnSuffix, "|"); got != tc.suffixes {
				t.Errorf("suffixes %q, want %q", got, tc.suffixes)
			}
			if len(c.Exprs) != tc.exprs || slices.Contains(c.Exprs, nil) {
				t.Errorf("expressions %v, want %d", c.Exprs, tc.exprs)
			}
		})
	}
}
