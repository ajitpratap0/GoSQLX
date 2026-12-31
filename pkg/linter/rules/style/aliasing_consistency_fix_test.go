// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package style

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
)

func TestAliasingASParameter(t *testing.T) {
	base := NewAliasingConsistencyRule(true)
	if names := base.ParamNames(); len(names) != 1 || names[0] != "as" {
		t.Fatalf("params = %v", names)
	}
	for _, bad := range []any{"implicit", "EXPLICIT", true, 1} {
		if _, err := base.WithParams(map[string]any{"as": bad}); err == nil {
			t.Errorf("accepted as=%v", bad)
		}
	}
	explicit, err := base.WithParams(map[string]any{"as": "explicit"})
	if err != nil {
		t.Fatal(err)
	}
	anyAS, err := explicit.(linter.Configurable).WithParams(map[string]any{"as": "any"})
	if err != nil {
		t.Fatal(err)
	}
	const sql = "SELECT u.id item FROM users u JOIN orders ON u.id=orders.id"
	for _, rule := range []linter.Rule{base, anyAS, explicit} {
		l := linter.New(rule)
		want := sql
		if rule == explicit {
			want = "SELECT u.id AS item FROM users AS u JOIN orders ON u.id=orders.id"
		}
		got, err := l.Fix(sql)
		if err != nil || got != want {
			t.Fatalf("Fix = %q, %v; want %q", got, err, want)
		}
		res := l.LintString(got, "")
		if res.SyntaxError() != nil || len(res.Violations) != 1 || res.Violations[0].CanAutoFix {
			t.Fatalf("want only the mixed-alias warning, got %+v", res)
		}
	}
}
