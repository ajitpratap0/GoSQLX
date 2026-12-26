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

package cmd

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/scaletest"
)

func newQuietValidator(dialect string) *Validator {
	return NewValidator(io.Discard, io.Discard, ValidatorOptions{Quiet: true, Dialect: dialect})
}

// TestScriptPos checks the running position against one computed from the
// start of the text, at every offset and for several step sizes.
func TestScriptPos(t *testing.T) {
	for _, src := range []string{
		"",
		"SELECT 1",
		"\n\n\n",
		"SELECT 1;\nSELECT 2;\n\n  SELECT 3",
		"SELECT 1;\r\nSELECT 2;\r\n",
		"\ufeffSELECT 'é\nü'; SELECT 2;\n",
	} {
		for step := 1; step <= 7; step++ {
			pos := scriptPos{src: src, line: 1}
			for off := 0; off <= len(src); off += step {
				before := src[:off]
				wantLine := 1 + strings.Count(before, "\n")
				wantCol := off - (strings.LastIndexByte(before, '\n') + 1)
				// Asking twice for the same offset must not count twice.
				for range 2 {
					if line, col := pos.advance(off); line != wantLine || col != wantCol {
						t.Fatalf("%q step %d offset %d: got %d:%d, want %d:%d", src, step, off, line, col, wantLine, wantCol)
					}
				}
			}
		}
	}
}

// TestCheckStatements_ErrorLine checks the statement number and start line in
// errors found by the statement-by-statement check.
func TestCheckStatements_ErrorLine(t *testing.T) {
	for _, tc := range []struct {
		name, dialect, src, want string
	}{
		{"first", "", "SELECT FROM WHERE;", "statement 1 (starting at line 1)"},
		{"same line", "", "SELECT 1; SELECT FROM WHERE;", "statement 2 (starting at line 1)"},
		{"repeated text", "", "SELECT 1;\nSELECT 1;\nSELECT 1;\nSELECT FROM WHERE;", "statement 4 (starting at line 3)"},
		{"newline inside string", "", "SELECT 'a\nb\nc'; SELECT FROM WHERE;", "statement 2 (starting at line 3)"},
		{"blank statements", "", ";\n;\nSELECT 1;;\n;SELECT FROM WHERE;", "statement 2 (starting at line 4)"},
		{"crlf", "", "SELECT 1;\r\nSELECT 2; SELECT FROM WHERE;", "statement 3 (starting at line 2)"},
		{"go batches", "sqlserver", "SELECT 1\nGO\nSELECT 2; SELECT FROM WHERE;", "statement 3 (starting at line 3)"},
		{"delimiter", "mysql", "DELIMITER //\nSELECT 1//\nDELIMITER ;\nSELECT 2; SELECT FROM WHERE;", "statement 3 (starting at line 4)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, _, err := newQuietValidator(tc.dialect).checkStatements(tc.src)
			if ok || err == nil {
				t.Fatalf("got ok=%v err=%v, want an error", ok, err)
			}
			if !strings.HasPrefix(err.Error(), tc.want+": ") {
				t.Errorf("got %q, want prefix %q", err, tc.want)
			}
		})
	}
}

// TestValidateData_PastTokenLimit validates scripts with more tokens than the
// tokenizer accepts at once, which are checked statement by statement.
func TestValidateData_PastTokenLimit(t *testing.T) {
	const n = 210_000 // five tokens each, just past tokenizer.MaxTokens
	script := strings.Repeat("SELECT id FROM users;\n", n)
	v := newQuietValidator("")

	if _, _, err := v.checkSQL(script, 0, 0); !isTokenLimitError(err) {
		t.Fatalf("script must pass the token limit, got %v", err)
	}
	if res := v.validateData("big.sql", []byte(script)); !res.Valid || res.Error != nil {
		t.Errorf("valid script: valid=%v err=%v", res.Valid, res.Error)
	}

	res := v.validateData("big.sql", []byte(script+"SELECT 1; SELECT FROM WHERE;\n"))
	want := fmt.Sprintf("statement %d (starting at line %d): ", n+2, n+1)
	if res.Valid || res.Error == nil || !strings.HasPrefix(res.Error.Error(), want) {
		t.Errorf("invalid last statement: valid=%v err=%v, want prefix %q", res.Valid, res.Error, want)
	}
}

// TestCheckStatements_LinearTime guards against rescanning the script from
// its start for every statement, both for line counts and, when the script is
// a single long line, for the start of the line.
func TestCheckStatements_LinearTime(t *testing.T) {
	const small, factor = 10_000, 8
	for _, tc := range []struct{ name, stmt string }{
		{"one statement per line", "SELECT id FROM users;\n"},
		{"single line", "SELECT id FROM users; "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newQuietValidator("")
			check := func(src string) func() {
				return func() {
					if ok, _, err := v.checkStatements(src); !ok || err != nil {
						t.Fatalf("got ok=%v err=%v", ok, err)
					}
				}
			}
			scaletest.AssertLinearGrowth(t, tc.name, 2*factor,
				check(strings.Repeat(tc.stmt, small)), check(strings.Repeat(tc.stmt, small*factor)))
		})
	}
}
