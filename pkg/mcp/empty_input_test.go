package mcp

import (
	"context"
	"testing"

	mcpmcp "github.com/mark3labs/mcp-go/mcp"
)

// Comment-only and lone-';' input is valid with zero statements on every
// tool surface (G1), never a positionless E2005.
func TestEmptyEquivalentInputAllTools(t *testing.T) {
	for _, in := range []string{"-- c", "/* c */", ";", " ; ;\n-- x"} {
		v, err := validateSQLInternal(in, "")
		if err != nil || v["valid"] != true || v["statement_count"] != 0 {
			t.Errorf("validate %q = %v, %v", in, v, err)
		}
		p, err := parseSQLInternal(in, "")
		if err != nil || p["statement_count"] != 0 {
			t.Errorf("parse %q = %v, %v", in, p, err)
		}
		m, err := extractMetadataInternal(in, "")
		if err != nil || len(m["tables"].([]string)) != 0 {
			t.Errorf("metadata %q = %v, %v", in, m, err)
		}
		f, err := formatSQLForDialect(in, 2, false, false, "")
		if err != nil || f["formatted_sql"] == nil {
			t.Errorf("format %q = %v, %v", in, f, err)
		}
	}
	// A genuinely invalid statement still fails.
	if _, err := parseSQLInternal("SELEC", ""); err == nil {
		t.Error("invalid SQL must still fail")
	}
}

func TestFormatSQLDialect(t *testing.T) {
	sql := "BEGIN TRY SELECT 1 END TRY BEGIN CATCH SELECT 2 END CATCH"
	if _, err := formatSQLForDialect(sql, 2, false, false, "mssql"); err != nil {
		t.Errorf("format under mssql: %v", err)
	}
	if _, err := formatSQLForDialect(sql, 2, false, false, "bogus"); err == nil {
		t.Error("unknown dialect must error")
	}
}

// An empty sql argument is input with no statements, as in the library, the
// CLI and WASM (#1051): every tool returns its empty result, not a "required"
// error. A missing or null sql argument is still an error.
func TestEmptySQLArgumentIsEmptyInput(t *testing.T) {
	ctx := context.Background()
	call := func(h func(context.Context, mcpmcp.CallToolRequest) (*mcpmcp.CallToolResult, error), args map[string]any) map[string]any {
		t.Helper()
		res, err := h(ctx, makeReq(args))
		if err != nil || res == nil || res.IsError {
			t.Fatalf("args %v: result %+v, err %v; want a normal result", args, res, err)
		}
		return unmarshalResult(t, res)
	}
	for _, dialect := range []string{"", "oracle"} {
		args := map[string]any{"sql": ""}
		if dialect != "" {
			args["dialect"] = dialect
		}
		if v := call(handleValidateSQL, args); v["valid"] != true || v["statement_count"] != 0.0 {
			t.Errorf("validate_sql %v = %v", args, v)
		}
		if f := call(handleFormatSQL, args); f["formatted_sql"] != "" {
			t.Errorf("format_sql %v = %v; want formatted_sql \"\" (gosqlx.Format)", args, f)
		}
		if p := call(handleParseSQL, args); p["statement_count"] != 0.0 {
			t.Errorf("parse_sql %v = %v", args, p)
		}
		if m := call(handleExtractMetadata, args); len(m["tables"].([]any)) != 0 {
			t.Errorf("extract_metadata %v = %v", args, m)
		}
		if l := call(handleLintSQL, args); l["violation_count"] != 0.0 {
			t.Errorf("lint_sql %v = %v", args, l)
		}
		if a := call(handleAnalyzeSQL, args); a["errors"] != nil {
			t.Errorf("analyze_sql %v reported errors: %v", args, a["errors"])
		}
	}
	if s := call(handleSecurityScan, map[string]any{"sql": ""}); s["is_clean"] != true {
		t.Errorf("security_scan \"\" = %v", s)
	}
	for _, args := range []map[string]any{{}, {"sql": nil}} {
		res, err := handleValidateSQL(ctx, makeReq(args))
		requireToolError(t, res, err, "parameter 'sql' is required")
	}
}

// WITH FUNCTION declarations are reported as unchecked procedural code, as by
// the CLI and WASM (#1051).
func TestValidateReportsWithFunctionAsUnchecked(t *testing.T) {
	v, err := validateSQLInternal("WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x*2; END; SELECT f(1) FROM dual", "oracle")
	if err != nil || v["valid"] != true {
		t.Fatalf("validate = %v, %v", v, err)
	}
	u, ok := v["unchecked_statements"].(map[string]any)
	if !ok || u["count"] != 1 {
		t.Fatalf("unchecked_statements = %v, want count 1", v["unchecked_statements"])
	}
	entries, ok := u["statements"].([]map[string]any)
	if !ok || len(entries) != 1 || entries[0]["kind"] != "WITH FUNCTION" || entries[0]["column"] != 1 {
		t.Errorf("unchecked statements = %v, want one WITH FUNCTION at column 1", u["statements"])
	}
}
