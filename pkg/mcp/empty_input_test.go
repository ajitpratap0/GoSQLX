package mcp

import "testing"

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
