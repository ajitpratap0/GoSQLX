// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFormatResultReportsNumericTrailingJunk(t *testing.T) {
	for _, dialect := range []string{"", "postgresql"} {
		result := formatResultFor("SELECT 1x", dialect)
		if result.Success || result.Formatted != "" || !strings.Contains(result.Error, "numeric literal") {
			t.Fatalf("dialect=%q: %+v; want error result", dialect, result)
		}
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		decoded := decodeMap(t, string(raw))
		success, ok := decoded["success"].(bool)
		if !ok || success || errorOf(decoded) == "" {
			t.Fatalf("error JSON = %s", raw)
		}
	}
}

// Blank input has nothing to format: the result is a success whose JSON
// carries "formatted": "", as gosqlx.Format returns "" (#1051). Without the
// key, a binding cannot tell an empty result from a missing one (pygosqlx
// fell back to echoing the input).
func TestFormatBlankInputCarriesEmptyFormatted(t *testing.T) {
	for _, sql := range []string{"", "   ", " \n\t"} {
		in := sql
		raws := []string{callLegacyRaw(exportFormat, &in)}
		for _, d := range []string{"postgresql", "oracle"} {
			dialect := d
			raws = append(raws, callDialectRaw(exportFormat, &in, &dialect))
		}
		for _, raw := range raws {
			decoded := decodeMap(t, raw)
			formatted, ok := decoded["formatted"].(string)
			if decoded["success"] != true || !ok || formatted != "" {
				t.Errorf("format(%q) JSON = %s; want success with \"formatted\":\"\"", sql, raw)
			}
		}
	}
	// Comment-only input, and input made only of terminators and comments,
	// is returned as written (gosqlx.Format's rule), so no comment is lost.
	for _, in := range []string{"-- keep\n", ";", "/* c */ ;", "/*!50001 c */ ;"} {
		for _, d := range []string{"", "mysql"} {
			if r := formatResultFor(in, d); !r.Success || r.Formatted != in {
				t.Errorf("format(%q, %q) = %+v; want the input unchanged", in, d, r)
			}
		}
	}
}
