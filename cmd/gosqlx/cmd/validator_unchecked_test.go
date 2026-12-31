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
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/output"
)

func TestValidateInputReportsUncheckedProceduralCode(t *testing.T) {
	cases := []struct {
		name      string
		dialect   string
		sql       string
		unchecked int
		firstLine int
	}{
		{"mysql routine body", "mysql", "SELECT 1;\nCREATE PROCEDURE p() BEGIN SELEC 1; END", 1, 2},
		{"plsql block", "oracle", "BEGIN SELECT 1 INTO x FROM dual DBMS_OUTPUT.PUT_LINE('x'); END;", 1, 1},
		{"mysql trigger body", "mysql", "CREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW BEGIN\nSET NEW.x = 1;\nSELEC 1; END", 1, 3},
		{"mysql trigger that parses", "mysql", "CREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW BEGIN SET NEW.x = 1; END", 0, 0},
		{"oracle package body", "oracle", "CREATE OR REPLACE PACKAGE BODY pk AS PROCEDURE a IS BEGIN NULL;\nSELEC 1 FROM dual; END; END pk;", 1, 2},
		{"oracle package body that parses", "oracle", "CREATE OR REPLACE PACKAGE BODY pk AS PROCEDURE a IS BEGIN NULL; END; END pk;", 0, 0},
		{"invalid statement in TRY block", "sqlserver", "BEGIN TRY SELEC 1 END TRY BEGIN CATCH END CATCH", 1, 1},
		{"T-SQL CREATE PROC", "sqlserver", "CREATE PROC p AS SELEC 1", 1, 1},
		{"T-SQL ALTER PROCEDURE", "sqlserver", "ALTER PROCEDURE p AS BEGIN SELEC 1 END", 1, 1},
		{"T-SQL ALTER PROC", "sqlserver", "ALTER PROC p AS SELEC 1", 1, 1},
		{"T-SQL procedure that parses", "sqlserver", "CREATE PROC p AS SELECT 1; RETURN 0", 0, 0},
		{"T-SQL ALTER FUNCTION", "sqlserver", "ALTER FUNCTION f() RETURNS INT AS BEGIN RETURN SELEC 1 END", 1, 1},
		{"T-SQL ALTER TRIGGER", "sqlserver", "ALTER TRIGGER t ON x AFTER INSERT AS SELEC 1", 1, 1},
		{"plain select", "postgresql", "SELECT 1", 0, 0},
		{"grant is not procedural", "postgresql", "GRANT SELECT ON t TO u", 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			v := NewValidator(&out, &errBuf, ValidatorOptions{Dialect: tc.dialect})
			res := v.ValidateInput("in.sql", []byte(tc.sql))
			if res.InvalidFiles != 0 || res.ValidFiles != 1 {
				t.Fatalf("expected valid, got %+v (%s)", res, errBuf.String())
			}
			got := res.Files[0].Unchecked
			if len(got) != tc.unchecked {
				t.Fatalf("unchecked = %+v, want %d", got, tc.unchecked)
			}
			if tc.unchecked == 0 {
				if strings.Contains(out.String(), "not fully checked") {
					t.Errorf("unexpected note: %q", out.String())
				}
				return
			}
			if got[0].Line != tc.firstLine {
				t.Errorf("line = %d, want %d", got[0].Line, tc.firstLine)
			}
			if !strings.Contains(out.String(), "Valid SQL (1 statement(s) contain procedural code that was not fully checked: line") {
				t.Errorf("missing note in %q", out.String())
			}

			// JSON and SARIF carry it too.
			js, err := output.FormatValidationJSON(res, []string{"in.sql"}, false)
			if err != nil {
				t.Fatal(err)
			}
			var parsed struct {
				Unchecked struct {
					Count int `json:"count"`
				} `json:"unchecked_statements"`
			}
			if err := json.Unmarshal(js, &parsed); err != nil || parsed.Unchecked.Count != tc.unchecked {
				t.Errorf("json count = %d (err %v), want %d", parsed.Unchecked.Count, err, tc.unchecked)
			}
			sarif, err := output.FormatSARIF(res, "test")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(sarif), `"level": "note"`) {
				t.Errorf("sarif has no note result")
			}

			// --strict fails it.
			strict := NewValidator(&bytes.Buffer{}, &bytes.Buffer{}, ValidatorOptions{Dialect: tc.dialect, StrictMode: true})
			sres := strict.ValidateInput("in.sql", []byte(tc.sql))
			if sres.InvalidFiles != 1 {
				t.Errorf("strict: want invalid, got %+v", sres)
			}
		})
	}
}

func TestStrictModeKeepsPlainSQLValid(t *testing.T) {
	v := NewValidator(&bytes.Buffer{}, &bytes.Buffer{}, ValidatorOptions{StrictMode: true})
	if res := v.ValidateInput("in.sql", []byte("SELECT 1")); res.InvalidFiles != 0 {
		t.Fatalf("plain SQL failed under --strict: %+v", res)
	}
}

// A TRY body with an invalid statement is reported with the stable kind
// "unknown", never the first word of the invalid text.
func TestUncheckedKindIsStable(t *testing.T) {
	v := NewValidator(&bytes.Buffer{}, &bytes.Buffer{}, ValidatorOptions{Dialect: "sqlserver"})
	res := v.ValidateInput("in.sql", []byte("BEGIN TRY SELEC 1 END TRY BEGIN CATCH END CATCH"))
	if len(res.Files) != 1 || len(res.Files[0].Unchecked) != 1 {
		t.Fatalf("unexpected result %+v", res)
	}
	if got := res.Files[0].Unchecked[0].Kind; got != "unknown" {
		t.Errorf("kind = %q, want unknown", got)
	}
}

// Empty, comment-only and lone-semicolon input is valid with no statements.
func TestValidateEmptyInputsAreValid(t *testing.T) {
	for _, sql := range []string{"", "  \n", "-- only a comment\n", ";", " ; ;\n"} {
		v := NewValidator(&bytes.Buffer{}, &bytes.Buffer{}, ValidatorOptions{})
		res := v.ValidateInput("in.sql", []byte(sql))
		if res.InvalidFiles != 0 || res.ValidFiles != 1 || len(res.Files[0].Unchecked) != 0 {
			t.Errorf("%q: want valid with no statements, got %+v", sql, res)
		}
	}
}

// An executable comment (/*! ... */) next to bare terminators is code the
// tokenizer cannot see, so it is not treated as empty input: it keeps the
// parse error it has always had instead of validating silently.
func TestValidateExecutableCommentOnlyIsNotEmpty(t *testing.T) {
	for _, sql := range []string{"/*!40101 SELEC garbage ((( */;", "/*M!100100 SET x=1 */;"} {
		v := NewValidator(&bytes.Buffer{}, &bytes.Buffer{}, ValidatorOptions{Dialect: "mysql"})
		if res := v.ValidateInput("in.sql", []byte(sql)); res.InvalidFiles != 1 {
			t.Errorf("%q: want invalid, got %+v", sql, res)
		}
	}
}

// When the file is validated statement by statement, an unchecked statement of a
// routine that starts mid-line reports its column in the file, not within the segment.
func TestUncheckedColumnIsFileRelative(t *testing.T) {
	v := NewValidator(&bytes.Buffer{}, &bytes.Buffer{}, ValidatorOptions{Dialect: "mysql"})
	ok, unchecked, err := v.checkStatements("SELECT 1; CREATE PROCEDURE p() BEGIN SELEC 1; END")
	if err != nil || !ok || len(unchecked) == 0 {
		t.Fatalf("ok=%v unchecked=%+v err=%v", ok, unchecked, err)
	}
	if got := unchecked[0].Column; got != 38 {
		t.Errorf("column = %d, want 38", got)
	}
}
