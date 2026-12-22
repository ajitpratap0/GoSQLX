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

package safety_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/safety"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// TestDropWithoutCondition_VerbatimNames checks that L013 names the object of
// a DROP kept as verbatim text exactly as the source wrote it. A bracketed
// name was cut off after its "[".
func TestDropWithoutCondition_VerbatimNames(t *testing.T) {
	for _, tc := range []struct{ kind, text, name string }{
		{"DROP SEQUENCE", "DROP SEQUENCE [dbo].[s]", "[dbo].[s]"},
		{"DROP SEQUENCE", "DROP SEQUENCE dbo.[my seq], [a]]b] ", "dbo.[my seq], [a]]b]"},
		{"DROP FUNCTION", "DROP FUNCTION [dbo].\"f\"", "[dbo].\"f\""},
		{"DROP SCHEMA", "DROP SCHEMA \"My S\"", "\"My S\""},
		{"DROP SCHEMA", "DROP SCHEMA s CASCADE", "s"},
	} {
		tree := &ast.AST{Statements: []ast.Statement{&ast.UtilityStatement{Kind: tc.kind, Text: tc.text}}}
		violations, err := safety.NewDropWithoutConditionRule().Check(linter.NewContext(tc.text, "<test>").WithAST(tree, nil))
		if err != nil || len(violations) != 1 {
			t.Fatalf("%s: violations = %v, err = %v", tc.text, violations, err)
		}
		if want := tc.kind + " " + tc.name + " is missing IF EXISTS"; violations[0].Message != want {
			t.Errorf("message = %q, want %q", violations[0].Message, want)
		}
		if want := "Use " + tc.kind + " IF EXISTS " + tc.name; violations[0].Suggestion != want {
			t.Errorf("suggestion = %q, want %q", violations[0].Suggestion, want)
		}
	}
	guarded := "DROP SEQUENCE IF EXISTS [dbo].[s]"
	tree := &ast.AST{Statements: []ast.Statement{&ast.UtilityStatement{Kind: "DROP SEQUENCE", Text: guarded}}}
	if v, err := safety.NewDropWithoutConditionRule().Check(linter.NewContext(guarded, "<test>").WithAST(tree, nil)); err != nil || len(v) != 0 {
		t.Errorf("%s: violations = %v, err = %v", guarded, v, err)
	}
}
