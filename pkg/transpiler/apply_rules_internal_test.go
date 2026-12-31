// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// Each rule's refused types are reported, not those of the last rule only.
func TestApplyRulesKeepsEveryRefusedType(t *testing.T) {
	refuse := func(name string) RewriteRule {
		return func(ast.Statement) error { return rules.TypeErrors{{Construct: name}} }
	}
	err := applyRules([]RewriteRule{refuse("type a"), refuse("type b")}, nil)
	if got, ok := errors.AsType[rules.TypeErrors](err); !ok || len(got) != 2 || got[0].Construct != "type a" || got[1].Construct != "type b" {
		t.Fatalf("got %v, want the types a and b", err)
	}
	if err := applyRules([]RewriteRule{func(ast.Statement) error { return nil }}, nil); err != nil {
		t.Fatalf("got %v, want nil", err)
	}
}
