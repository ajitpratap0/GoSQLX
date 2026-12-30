// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/output"
	pkgerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
)

// TestCheckStatements_ErrorPosition checks that the statement-by-statement
// check reports positions in the script, as the whole-script check does.
func TestCheckStatements_ErrorPosition(t *testing.T) {
	const bad = "SELECT FROM WHERE;" // fails at FROM, column 8
	for _, tc := range []struct {
		name, dialect, src       string
		number, start, line, col int
	}{
		{"first statement", "", bad, 1, 1, 1, 8},
		{"lf", "", "SELECT 1;\nSELECT 2;\n" + bad, 3, 3, 3, 8},
		{"crlf", "", "SELECT 1;\r\nSELECT 2;\r\n" + bad, 3, 3, 3, 8},
		{"same line", "", "SELECT 1; SELECT 2; " + bad, 3, 1, 1, 28},
		{"same later line", "", "SELECT 1;\nSELECT 2; " + bad, 3, 2, 2, 18},
		{"error on a later line of the statement", "", "SELECT 1;\n\nSELECT id,\n  name\nFROM t\nWHERE;", 2, 3, 6, 6},
		{"after a multi-line statement", "", "SELECT id\nFROM t; " + bad, 2, 2, 2, 16},
		{"newline in a string", "", "SELECT 'a\nb'; " + bad, 2, 2, 2, 12},
		{"indented", "", "SELECT 1;\n\t " + bad, 2, 2, 2, 10},
		{"comment before the statement", "", "SELECT 1;\n-- note\n" + bad, 2, 2, 3, 8},
		{"utf-8 before, same line", "", "SELECT 'é漢'; " + bad, 2, 1, 1, 24}, // columns count bytes
		{"utf-8 before, next line", "", "SELECT 'é漢';\n" + bad, 2, 2, 2, 8},
		{"byte order mark", "", "\ufeffSELECT 1; " + bad, 2, 1, 1, 18},
		{"go batches", "sqlserver", "SELECT 1\nGO\nSELECT 2\nGO\n  " + bad, 3, 5, 5, 10},
		{"unterminated string", "", "SELECT 1;\n\nSELECT 2; SELECT 'abc", 3, 3, 3, 18},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := NewValidator(io.Discard, io.Discard, ValidatorOptions{Dialect: tc.dialect, Quiet: true})
			ok, _, err := v.checkStatements(tc.src)
			if ok || err == nil {
				t.Fatalf("got ok=%v err=%v, want an error", ok, err)
			}
			if want := fmt.Sprintf("statement %d (starting at line %d): ", tc.number, tc.start); !strings.HasPrefix(err.Error(), want) {
				t.Errorf("got %q, want prefix %q", err, want)
			}
			if want := fmt.Sprintf(" at line %d, column %d: ", tc.line, tc.col); !strings.Contains(err.Error(), want) {
				t.Errorf("got %q, want %q in it", err, want)
			}

			var got, whole *pkgerrors.Error
			if !errors.As(err, &got) || got.Location.Line != tc.line || got.Location.Column != tc.col {
				t.Errorf("got error %+v, want position %d:%d", got, tc.line, tc.col)
			}
			_, _, wholeErr := v.checkSQL(tc.src, 0, 0)
			if !errors.As(wholeErr, &whole) {
				t.Fatalf("whole script: got %v, want a structured error", wholeErr)
			}
			if got != nil && got.Location != whole.Location {
				t.Errorf("position %v differs from %v for the whole script", got.Location, whole.Location)
			}
			if whole.Context != nil && whole.Context.SQL != "" && !strings.HasSuffix(err.Error(), wholeErr.Error()) {
				t.Errorf("source excerpt differs\ngot:\n%v\nwant:\n%v", err, wholeErr)
			}
		})
	}
}

// TestValidateData_ErrorPositionPastTokenLimit checks the text and JSON output
// for a script that is too big to be checked as a whole.
func TestValidateData_ErrorPositionPastTokenLimit(t *testing.T) {
	// Few statements with many tokens each, so that the test is fast.
	stmt := "SELECT id FROM t\nWHERE id IN (1" + strings.Repeat(",1", 180_000) + ");\n"
	script := strings.Repeat(stmt, 3) + "SELECT 1; SELECT FROM WHERE;\n"

	var stderr strings.Builder
	v := NewValidator(io.Discard, &stderr, ValidatorOptions{})
	if _, _, err := v.checkSQL(script, 0, 0); !isTokenLimitError(err) {
		t.Fatalf("script must pass the token limit, got %v", err)
	}

	result := v.ValidateInput("big.sql", []byte(script))
	const want = "statement 5 (starting at line 7): parsing failed: Error E2002 at line 7, column 18: "
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("text output: got %q, want %q in it", stderr.String(), want)
	}

	data, err := output.FormatValidationJSON(result, []string{"big.sql"}, false)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Errors []struct {
			Message  string
			Position struct{ Line, Column int }
		}
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Errors) != 1 {
		t.Fatalf("got %d errors, want 1", len(got.Errors))
	}
	if e := got.Errors[0]; e.Position.Line != 7 || e.Position.Column != 18 || !strings.HasPrefix(e.Message, want) {
		t.Errorf("JSON output: got %+v, want position 7:18", e)
	}
}
