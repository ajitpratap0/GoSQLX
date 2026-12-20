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

package mcp

import (
	"context"
	"reflect"
	"strings"
	"testing"

	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	mcpmcp "github.com/mark3labs/mcp-go/mcp"
)

func TestHandleParseSQL_Dialect(t *testing.T) {
	for _, dialect := range sqlkeywords.DialectNames() {
		t.Run(dialect, func(t *testing.T) {
			res, err := handleParseSQL(context.Background(), makeReq(map[string]any{"sql": "SELECT 1", "dialect": dialect}))
			if err != nil || res == nil || res.IsError {
				t.Fatalf("parse failed: result=%+v, error=%v", res, err)
			}
			data := unmarshalResult(t, res)
			if data["statement_count"] != float64(1) {
				t.Fatalf("statement_count = %v, want 1", data["statement_count"])
			}
		})
	}
	for _, tc := range []struct {
		name    string
		dialect any
		want    string
	}{
		{"unknown", "not-a-dialect", "unknown SQL dialect"},
		{"wrong type", 5.0, "parameter 'dialect' must be a string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := handleParseSQL(context.Background(), makeReq(map[string]any{"sql": "SELECT 1", "dialect": tc.dialect}))
			requireToolError(t, res, err, tc.want)
		})
	}
}

func TestHandleParseSQL_SQLServerBatchCount(t *testing.T) {
	res, err := handleParseSQL(context.Background(), makeReq(map[string]any{"sql": "SELECT 1\nGO 3\nSELECT 2\nGO\n", "dialect": "sqlserver"}))
	if err != nil || res == nil || res.IsError {
		t.Fatalf("parse failed: result=%+v, error=%v", res, err)
	}
	data := unmarshalResult(t, res)
	if data["statement_count"] != float64(2) {
		t.Fatalf("statement_count = %v, want 2", data["statement_count"])
	}
	got, ok := data["statement_types"].([]any)
	if !ok {
		t.Fatalf("statement_types has type %T", data["statement_types"])
	}
	if !reflect.DeepEqual(got, []any{"*ast.SelectStatement", "*ast.SelectStatement"}) {
		t.Errorf("statement_types = %v", got)
	}
}

func TestParseSQL_DialectSchema(t *testing.T) {
	tool := New(DefaultConfig()).mcpSrv.GetTool("parse_sql")
	if tool == nil {
		t.Fatal("parse_sql tool not registered")
	}
	prop, ok := tool.Tool.InputSchema.Properties["dialect"].(map[string]any)
	if !ok {
		t.Fatalf("dialect property has type %T", tool.Tool.InputSchema.Properties["dialect"])
	}
	got, ok := prop["enum"].([]string)
	if !ok {
		t.Fatalf("dialect enum has type %T", prop["enum"])
	}
	if !reflect.DeepEqual(got, dialectEnum) {
		t.Errorf("dialect enum = %v", got)
	}
	for _, required := range tool.Tool.InputSchema.Required {
		if required == "dialect" {
			t.Error("dialect must remain optional")
		}
	}
}

func TestFormatSQL_CommentDescription(t *testing.T) {
	tool := New(DefaultConfig()).mcpSrv.GetTool("format_sql")
	if tool == nil {
		t.Fatal("format_sql tool not registered")
	}
	for _, want := range []string{"Comments are preserved", "unplaceable optimizer hints"} {
		if !strings.Contains(tool.Tool.Description, want) {
			t.Errorf("description %q missing %q", tool.Tool.Description, want)
		}
	}
}

func TestMCP_DialectAliasesAndUnknown(t *testing.T) {
	for _, d := range []string{"PostgreSQL", "pg", "mssql", "tsql", "sql-server", "sqlite3", "BigQuery"} {
		for name, h := range map[string]func(context.Context, mcpmcp.CallToolRequest) (*mcpmcp.CallToolResult, error){
			"validate_sql": handleValidateSQL, "parse_sql": handleParseSQL,
		} {
			res, err := h(context.Background(), makeReq(map[string]any{"sql": "SELECT 1", "dialect": d}))
			if err != nil || res == nil || res.IsError {
				t.Errorf("%s dialect %q: res=%+v err=%v", name, d, res, err)
			}
		}
	}
	res, err := handleValidateSQL(context.Background(), makeReq(map[string]any{"sql": "SELECT 1", "dialect": "nosuch"}))
	requireToolError(t, res, err, "valid dialects:")
}

func TestAnalyzeSQLFormatsTSQLBlockUnderDialect(t *testing.T) {
	const sql = "BEGIN TRY\n UPDATE a SET x = 1\nEND TRY\nBEGIN CATCH\n SELECT 1\nEND CATCH"
	res, err := formatSQLForDialect(sql, 2, false, false, "mssql")
	if err != nil {
		t.Fatalf("formatSQLForDialect with dialect: %v", err)
	}
	if got, _ := res["formatted_sql"].(string); got == "" {
		t.Fatalf("empty formatted_sql: %v", res)
	}
	if _, err := formatSQLForDialect(sql, 2, false, false, "bogus"); err == nil {
		t.Fatal("expected an error for an unknown dialect")
	}
}

func TestDialectEnumIncludesAliases(t *testing.T) {
	for _, tool := range []string{"validate_sql", "parse_sql", "format_sql", "analyze_sql", "extract_metadata", "lint_sql"} {
		tl := New(DefaultConfig()).mcpSrv.GetTool(tool)
		if tl == nil {
			t.Fatalf("%s not registered", tool)
		}
		prop, ok := tl.Tool.InputSchema.Properties["dialect"].(map[string]any)
		if !ok {
			t.Fatalf("%s: no dialect property", tool)
		}
		enum, _ := prop["enum"].([]string)
		have := map[string]bool{}
		for _, e := range enum {
			have[e] = true
		}
		for _, want := range []string{"sqlserver", "mssql", "tsql", "pg", "postgres"} {
			if !have[want] {
				t.Errorf("%s: dialect enum missing %q", tool, want)
			}
		}
	}
}

func TestMCP_DialectDescriptionNamesCaseAndAliases(t *testing.T) {
	srv := New(DefaultConfig()).mcpSrv
	for _, name := range []string{"validate_sql", "format_sql", "parse_sql", "extract_metadata", "lint_sql", "analyze_sql"} {
		tool := srv.GetTool(name)
		if tool == nil {
			t.Fatalf("%s not registered", name)
		}
		prop, ok := tool.Tool.InputSchema.Properties["dialect"].(map[string]any)
		if !ok {
			t.Fatalf("%s: dialect property missing", name)
		}
		desc, _ := prop["description"].(string)
		for _, want := range []string{"case-insensitive", "aliases are accepted", "mssql", "postgres"} {
			if !strings.Contains(desc, want) {
				t.Errorf("%s: dialect description %q missing %q", name, desc, want)
			}
		}
	}
}
