// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"encoding/json"
	"io"
	"testing"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/output"
)

// TestSARIFPositions checks the region of SARIF results. Lines are those of the
// JSON output. Columns count UTF-16 code units, as columnKind says, not bytes.
func TestSARIFPositions(t *testing.T) {
	const (
		parsing = "sql-parsing-error"
		lexical = "sql-tokenization-error"
		bad     = "SELECT FROM WHERE;" // fails at FROM, column 8
	)
	at := func(line, col int) output.SARIFRegion {
		return output.SARIFRegion{StartLine: line, StartColumn: col}
	}
	for _, tc := range []struct {
		name, dialect, src, rule string
		strict                   bool
		want                     []output.SARIFRegion
	}{
		{name: "first line", src: bad, rule: parsing, want: []output.SARIFRegion{at(1, 8)}},
		{name: "multi-line", src: "SELECT 1;\nSELECT id,\n  name\nFROM t\nWHERE;", rule: parsing, want: []output.SARIFRegion{at(5, 6)}},
		{name: "crlf", src: "SELECT 1;\r\nSELECT 2;\r\n" + bad, rule: parsing, want: []output.SARIFRegion{at(3, 8)}},
		{name: "same line", src: "SELECT 1; SELECT 2; " + bad, rule: parsing, want: []output.SARIFRegion{at(1, 28)}},
		{name: "tab", src: "SELECT 1;\n\t" + bad, rule: parsing, want: []output.SARIFRegion{at(2, 9)}},
		{name: "end of input", src: "SELECT 1;\nSELECT * FROM t WHERE a =", rule: parsing, want: []output.SARIFRegion{at(2, 26)}},
		// é, 漢 and 😀 are 2, 3 and 4 bytes, and 1, 1 and 2 code units.
		{name: "utf-8 before the error", src: "SELECT 'é漢😀'; " + bad, rule: parsing, want: []output.SARIFRegion{at(1, 23)}},
		{name: "utf-8 on an earlier line", src: "SELECT 'é漢😀';\n" + bad, rule: parsing, want: []output.SARIFRegion{at(2, 8)}},
		{name: "utf-8 before a lexical error", src: "SELECT 1;\nSELECT 'é漢😀', 'open", rule: lexical, want: []output.SARIFRegion{at(2, 16)}},
		{name: "byte order mark", src: "\ufeffSELECT 1; " + bad, rule: parsing, want: []output.SARIFRegion{at(1, 18)}},
		{
			name: "unchecked statements", dialect: "mysql", rule: output.RuleUncheckedProcedural,
			src:  "SELECT 'é漢😀'; CREATE PROCEDURE p() BEGIN SELEC 1; END;\nCREATE PROCEDURE q() BEGIN SELEC 1; END",
			want: []output.SARIFRegion{at(1, 43), at(2, 28)},
		},
		{
			// The strict error is about the file and has no position.
			name: "strict", dialect: "mysql", strict: true, rule: output.RuleUncheckedProcedural,
			src:  "SELECT 1;\n CREATE PROCEDURE p() BEGIN SELEC 1; END",
			want: []output.SARIFRegion{at(1, 0), at(2, 29)},
		},
		{name: "valid", src: "SELECT 1;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := NewValidator(io.Discard, io.Discard, ValidatorOptions{Dialect: tc.dialect, StrictMode: tc.strict})
			run := sarifRun(t, v.ValidateInput("in.sql", []byte(tc.src)))
			if len(run.Results) != len(tc.want) {
				t.Fatalf("got %d results, want %d", len(run.Results), len(tc.want))
			}
			for i, res := range run.Results {
				if res.RuleID != tc.rule {
					t.Errorf("result %d: rule %q, want %q", i, res.RuleID, tc.rule)
				}
				if got := res.Locations[0].PhysicalLocation.Region; got != tc.want[i] {
					t.Errorf("result %d: region %+v, want %+v", i, got, tc.want[i])
				}
			}
			wantKind := ""
			if len(tc.want) > 0 {
				wantKind = "utf16CodeUnits"
			}
			if run.ColumnKind != wantKind {
				t.Errorf("columnKind %q, want %q", run.ColumnKind, wantKind)
			}
		})
	}
}

// TestSARIFUnknownPosition checks that an error without a position is still
// reported on line 1, without a column.
func TestSARIFUnknownPosition(t *testing.T) {
	v := NewValidator(io.Discard, io.Discard, ValidatorOptions{})
	result, err := v.Validate([]string{t.TempDir() + "/missing.sql"})
	if err != nil {
		t.Fatal(err)
	}
	run := sarifRun(t, result)
	if len(run.Results) != 1 {
		t.Fatalf("got %d results, want 1", len(run.Results))
	}
	if got, want := run.Results[0].Locations[0].PhysicalLocation.Region, (output.SARIFRegion{StartLine: 1}); got != want {
		t.Errorf("region %+v, want %+v", got, want)
	}
	if run.ColumnKind != "" {
		t.Errorf("columnKind %q without a column", run.ColumnKind)
	}
}

func sarifRun(t *testing.T, result *output.ValidationResult) output.SARIFRun {
	t.Helper()
	data, err := output.FormatSARIF(result, "test")
	if err != nil {
		t.Fatal(err)
	}
	var doc output.SARIF
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("got %d runs, want 1", len(doc.Runs))
	}
	return doc.Runs[0]
}
