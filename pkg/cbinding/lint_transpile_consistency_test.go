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

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// gosqlx_lint reports the verdict of `gosqlx lint` (#1051): error-severity
// violations and SQL that does not parse fail; warnings and info do not.
func TestLint_ReportsTheCLIVerdict(t *testing.T) {
	cases := []struct {
		name, sql               string
		passed                  bool
		errors, warnings, infos int
		parseErr                string
	}{
		{name: "clean", sql: "SELECT id FROM users", passed: true},
		{name: "warning", sql: "SELECT id from users", passed: true, warnings: 1},
		{name: "info", sql: "SELECT  id FROM users", passed: true, infos: 1},
		{name: "error", sql: "SELECT id\n \tFROM users", errors: 1},
		{name: "parse error", sql: "SELEC id FROM users", parseErr: "E2002"},
		{name: "empty", sql: "", passed: true},
		{name: "comment only", sql: "-- c", passed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := lintRaw(tc.sql, nil)
			r := decodeLint(t, raw)
			if !r.Success || r.Passed != tc.passed || r.ErrorCount != tc.errors || r.WarningCount != tc.warnings || r.InfoCount != tc.infos {
				t.Errorf("lint(%q) = %s", tc.sql, raw)
			}
			if tc.parseErr == "" && r.ParseError != "" || !strings.Contains(r.ParseError, tc.parseErr) {
				t.Errorf("parse_error = %q, want %q", r.ParseError, tc.parseErr)
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(raw), &m); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"passed", "error_count", "warning_count", "info_count"} {
				if _, ok := m[key]; !ok {
					t.Errorf("result lacks %q: %s", key, raw)
				}
			}
		})
	}
}

// Input with no statements transpiles to "" with success, as gosqlx.Transpile
// does (#1051); "sql" is always present.
func TestTranspile_EmptyInputIsEmptyOutput(t *testing.T) {
	from, to := "mysql", "postgresql"
	for _, sql := range []string{"", "   ", "\n\t\n", "-- c", "/* c */", ";", " ; ;"} {
		raw := transpileRaw(&sql, &from, &to)
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		if m["success"] != true || m["sql"] != "" {
			t.Errorf("transpile(%q) = %s, want success with sql \"\"", sql, raw)
		}
	}
	// NULL sql reads as "", as in every other export.
	if raw := transpileRaw(nil, &from, &to); raw != `{"success":true,"sql":""}` {
		t.Errorf("transpile(NULL) = %s", raw)
	}
	bad := "SELEC 1"
	var m map[string]any
	if err := json.Unmarshal([]byte(transpileRaw(&bad, &from, &to)), &m); err != nil {
		t.Fatal(err)
	}
	if m["success"] != false || m["sql"] != "" {
		t.Errorf("transpile of invalid SQL = %v, want failure with sql \"\"", m)
	}
}
