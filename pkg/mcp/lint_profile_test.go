// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	mcpmcp "github.com/mark3labs/mcp-go/mcp"
)

func TestLintProfileSchema(t *testing.T) {
	c := newInProcessClient(t)
	list, err := c.ListTools(t.Context(), mcpmcp.ListToolsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tool := range list.Tools {
		prop, present := tool.InputSchema.Properties["profile"]
		if tool.Name != "lint_sql" {
			if present {
				t.Errorf("%s unexpectedly advertises profile", tool.Name)
			}
			continue
		}
		found = true
		p := mustMap(t, prop, "lint_sql.profile")
		if p["type"] != "string" || p["default"] != "core" || !reflect.DeepEqual(p["enum"], []any{"core", "full"}) ||
			slices.Contains(tool.InputSchema.Required, "profile") {
			t.Errorf("unexpected profile schema: %+v", tool.InputSchema)
		}
	}
	if !found {
		t.Fatal("lint_sql not listed")
	}
}

func TestLintProfileProtocol(t *testing.T) {
	c := newInProcessClient(t)
	const sql = "DELETE FROM users"
	call := func(name string, args map[string]any) map[string]any {
		t.Helper()
		req := makeReq(args)
		req.Params.Name = name
		res, err := c.CallTool(t.Context(), req)
		if err != nil || res == nil || res.IsError {
			t.Fatalf("%s: %+v, %v", name, res, err)
		}
		data := extractProtocolResult(t, res)
		if !reflect.DeepEqual(data, metaMap(t, res.StructuredContent)) {
			t.Fatal("structured content differs from text JSON")
		}
		return data
	}
	full := call("lint_sql", map[string]any{"sql": sql, "profile": "full"})
	if full["passed"] != false || full["error_count"] != 1.0 || full["violation_count"] != 1.0 {
		t.Fatalf("full verdict: %v", full)
	}
	violations, ok := full["violations"].([]any)
	if !ok || len(violations) != 1 {
		t.Fatalf("violations: %v", full["violations"])
	}
	v := mustMap(t, violations[0], "L011")
	if v["rule"] != "L011" || v["severity"] != "error" || v["line"] != 1.0 || v["column"] != 1.0 {
		t.Errorf("unexpected DELETE finding: %v", v)
	}
	base := call("lint_sql", map[string]any{"sql": sql})
	core := call("lint_sql", map[string]any{"sql": sql, "profile": "core"})
	analysis := call("analyze_sql", map[string]any{"sql": sql})
	if base["passed"] != true || base["violation_count"] != 0.0 || !reflect.DeepEqual(base, core) || !reflect.DeepEqual(base, analysis["lint"]) {
		t.Errorf("default %v, core %v, analyze lint %v", base, core, analysis["lint"])
	}
	for _, bad := range []any{"", "FULL", "other", " full ", nil, false, 1.0, []any{}, map[string]any{}} {
		req := makeReq(map[string]any{"sql": sql, "profile": bad})
		req.Params.Name = "lint_sql"
		res, err := c.CallTool(t.Context(), req)
		requireToolError(t, res, err, "profile")
	}
}

func TestLintProfileHandler(t *testing.T) {
	for _, tc := range []struct {
		sql, dialect, rule, count string
		passed                    bool
	}{
		{"SELECT * FROM users", "", "L016", "warning_count", true},
		{"SELECT id FROM users LIMIT 2", "pg", "L028", "warning_count", true},
		{"SELECT TOP 10 * FROM [users]", "tsql", "L016", "warning_count", true},
		{"SELECT '" + strings.Repeat("a", 101) + "'", "pg", "L005", "info_count", true},
		{"SELEC id FROM users  ", "mysql", "L001", "warning_count", false},
	} {
		req := makeReq(map[string]any{"sql": tc.sql, "dialect": tc.dialect, "profile": "full"})
		res, err := handleLintSQL(t.Context(), req)
		if err != nil || res == nil || res.IsError {
			t.Fatalf("%s: %+v, %v", tc.rule, res, err)
		}
		data := unmarshalResult(t, res)
		parseErr, _ := data["parse_error"].(string)
		if data["passed"] != tc.passed || (parseErr == "") != tc.passed {
			t.Errorf("%s: unexpected verdict %v", tc.rule, data)
		}
		findings, _ := data["violations"].([]any)
		count, _ := data[tc.count].(float64)
		if count < 1 || !slices.ContainsFunc(findings, func(v any) bool {
			return mustMap(t, v, "violation")["rule"] == tc.rule
		}) {
			t.Errorf("missing %s: %v", tc.rule, data)
		}
	}
	for _, bad := range []any{"unknown", nil, 42} {
		res, err := handleLintSQL(t.Context(), makeReq(map[string]any{"sql": "", "profile": bad}))
		requireToolError(t, res, err, "profile")
	}
	res, err := handleLintSQL(t.Context(), makeReq(map[string]any{"sql": "SELECT 1", "profile": "full", "dialect": "bogus"}))
	requireToolError(t, res, err, "unknown SQL dialect")
}
