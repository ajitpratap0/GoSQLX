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

package gosqlx

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// An Oracle table function can name a database link, FROM pkg.f@remote_db(1).
// The link was parsed into TableModifiers.DBLink, as for a plain table
// (t@remote), but both renderers dropped it for a function, which called a
// local function instead of the remote one.
func TestOracleTableFunctionDBLink(t *testing.T) {
	cases := []struct {
		name, sql, want string
		link, fn        string
	}{
		{"empty args", "SELECT * FROM A@A()", "SELECT *\nFROM A@A()", "A", "A"},
		{"qualified", "SELECT * FROM pkg.f@remote_db(1)", "SELECT *\nFROM pkg.f@remote_db(1)", "remote_db", "pkg.f"},
		{"schema pkg fn and alias", "SELECT * FROM s.pkg.f@lnk(1,2) x", "SELECT *\nFROM s.pkg.f@lnk(1, 2) x", "lnk", "s.pkg.f"},
		{"dotted link", "SELECT * FROM f@lnk.example.com(1)", "SELECT *\nFROM f@lnk.example.com(1)", "lnk.example.com", "f"},
		{"join", "SELECT * FROM a JOIN pkg.f@r(1) b ON 1 = 1", "SELECT *\nFROM a\nINNER JOIN pkg.f@r(1) b ON 1 = 1", "r", "pkg.f"},
		{"plain table keeps its link", "SELECT * FROM t@remote x", "SELECT *\nFROM t@remote x", "remote", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FormatWithDialect(tc.sql, DefaultFormatOptions(), keywords.DialectOracle)
			if err != nil {
				t.Fatalf("format: %v", err)
			}
			if got != tc.want {
				t.Errorf("format = %q, want %q", got, tc.want)
			}
			// The output reparses to the same link and function.
			tree, err := ParseWithDialect(got, keywords.DialectOracle)
			if err != nil {
				t.Fatalf("reparse %q: %v", got, err)
			}
			sel, ok := tree.Statements[0].(*ast.SelectStatement)
			if !ok {
				t.Fatalf("expected SelectStatement, got %T", tree.Statements[0])
			}
			ref := sel.From[0]
			if len(sel.From) > 0 && sel.Joins != nil && len(sel.Joins) > 0 {
				ref = sel.Joins[0].Right
			}
			if ref.Modifiers == nil || ref.Modifiers.DBLink != tc.link {
				t.Errorf("DBLink = %+v, want %q", ref.Modifiers, tc.link)
			}
			if tc.fn != "" && (ref.TableFunc == nil || ref.TableFunc.Name != tc.fn) {
				t.Errorf("TableFunc = %+v, want %q", ref.TableFunc, tc.fn)
			}
			if again, err := FormatWithDialect(got, DefaultFormatOptions(), keywords.DialectOracle); err != nil || again != got {
				t.Errorf("not idempotent: %q (err %v)", again, err)
			}
			// AST.SQL() keeps the link too.
			if s := tree.SQL(); s == "" || !containsLink(s, tc.link) {
				t.Errorf("SQL() = %q lost link %q", s, tc.link)
			}
		})
	}
}

func containsLink(sql, link string) bool {
	for i := 0; i+1+len(link) <= len(sql); i++ {
		if sql[i] == '@' && sql[i+1:i+1+len(link)] == link {
			return true
		}
	}
	return false
}
