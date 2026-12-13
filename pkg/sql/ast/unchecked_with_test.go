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

package ast_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Oracle WITH FUNCTION / WITH PROCEDURE declarations are kept as verbatim
// text, so UncheckedStatements reports one entry per WITH clause, at the WITH
// keyword, named after its first declaration (#1051).
func TestUncheckedStatementsWithDeclarations(t *testing.T) {
	cases := []struct {
		name         string
		declarations string
		wantKind     string // "" means no entry
	}{
		{"function", "FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END;", "WITH FUNCTION"},
		{"procedure", "PROCEDURE p IS BEGIN NULL; END; FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END;", "WITH PROCEDURE"},
		{"procedure lower case", "procedure p is begin null; end;", "WITH PROCEDURE"},
		{"shorter than PROCEDURE", "FUNC", "WITH FUNCTION"},
		{"no declarations", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pos := models.Location{Line: 2, Column: 3}
			sel := &ast.SelectStatement{With: &ast.WithClause{Declarations: tc.declarations, Pos: pos}}
			tree := &ast.AST{Statements: []ast.Statement{&ast.SelectStatement{}, sel}}
			got := tree.UncheckedStatements()
			if tc.wantKind == "" {
				if len(got) != 0 {
					t.Fatalf("UncheckedStatements() = %+v; want none", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("UncheckedStatements() = %+v; want one entry", got)
			}
			if got[0].Index != 1 || got[0].Kind != tc.wantKind || got[0].Pos != pos {
				t.Errorf("UncheckedStatements()[0] = %+v; want index 1, kind %q at %+v", got[0], tc.wantKind, pos)
			}
		})
	}
}
