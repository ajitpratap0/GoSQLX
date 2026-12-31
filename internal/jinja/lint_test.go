// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package jinja

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// Report every marker to exercise the boundary between SQL and templates.
type markerRule struct{ linter.BaseRule }

func (markerRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	var vs []linter.Violation
	for i, line := range ctx.Lines {
		if col := strings.Index(line, "zj"); col >= 0 {
			vs = append(vs, linter.Violation{Location: models.Location{Line: i + 1, Column: col + 1}, Message: strings.ToUpper(line), Line: line})
		}
	}
	return vs, nil
}
func (markerRule) Fix(s string, _ []linter.Violation) (string, error) { return s, nil }

func TestLintAndFix(t *testing.T) {
	const sql = "{{ config() }}\nwith t as (\n{{ build_query() }}\n) select\n{{ var('x') }},\n'{{ var('y') }}' from t"
	l := linter.New(markerRule{})
	result := Lint(l, sql, "test.sql")
	if err := result.SyntaxError(); err != nil {
		t.Fatal(err)
	}
	if len(result.Violations) != 1 {
		t.Fatalf("expected only name finding: %+v", result.Violations)
	}
	v := result.Violations[0]
	if v.Line != "{{ var('x') }}," || v.Message != v.Line || v.Location.Line != 5 {
		t.Fatalf("bad diagnostic: %+v", v)
	}
	out, err := Fix(l, sql, func(_ *linter.Linter, s string, vs []linter.Violation) string {
		if len(vs) != 1 || strings.Contains(s, "{{") || !strings.Contains(s, "SELECT zj") {
			t.Errorf("expected masked SQL, got %q, %+v", s, vs)
		}
		return s + s
	})
	if err == nil || out != "" {
		t.Fatalf("unsafe fix returned %q, %v", out, err)
	}
}
