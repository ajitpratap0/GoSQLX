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

package ast

import "testing"

// TestTableFuncSQLWithLink covers every branch of TableFuncSQLWithLink: no
// link, the rendered name as a prefix of the call, a renderer that changed
// the name (link before the argument list), and a call without parentheses.
func TestTableFuncSQLWithLink(t *testing.T) {
	linked := &TableReference{Modifiers: &TableModifiers{DBLink: "remote_db"}}
	tests := []struct {
		name          string
		ref           *TableReference
		call, nameSQL string
		want          string
	}{
		{"nil reference", nil, "pkg.f(1)", "pkg.f", "pkg.f(1)"},
		{"no modifiers", &TableReference{}, "pkg.f(1)", "pkg.f", "pkg.f(1)"},
		{"empty link", &TableReference{Modifiers: &TableModifiers{}}, "pkg.f(1)", "pkg.f", "pkg.f(1)"},
		{"name prefix", linked, "pkg.f(1, 2)", "pkg.f", "pkg.f@remote_db(1, 2)"},
		{"name changed by the renderer", linked, "PKG.F(1)", "pkg.f", "PKG.F@remote_db(1)"},
		{"no argument list", linked, "PKG.F", "pkg.f", "PKG.F@remote_db"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := TableFuncSQLWithLink(tc.ref, tc.call, tc.nameSQL); got != tc.want {
				t.Errorf("TableFuncSQLWithLink(%q, %q) = %q, want %q", tc.call, tc.nameSQL, got, tc.want)
			}
		})
	}
}
