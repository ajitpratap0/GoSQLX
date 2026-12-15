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
	"strings"
	"testing"
)

// lint_sql reports its verdict with the rule of `gosqlx lint` (#1051):
// error-severity violations and SQL that does not parse fail, warnings and
// info do not (the CLI fails warnings only with --fail-on-warn).
func TestLintSQLReportsTheCLIVerdict(t *testing.T) {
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
			data, err := lintSQLInternal(tc.sql, "")
			if err != nil {
				t.Fatalf("lint: %v", err)
			}
			if data["passed"] != tc.passed {
				t.Errorf("passed = %v, want %v (%v)", data["passed"], tc.passed, data)
			}
			for key, want := range map[string]int{"error_count": tc.errors, "warning_count": tc.warnings, "info_count": tc.infos} {
				if data[key] != want {
					t.Errorf("%s = %v, want %d", key, data[key], want)
				}
			}
			pe, has := data["parse_error"].(string)
			if tc.parseErr == "" && has {
				t.Errorf("parse_error = %q, want none", pe)
			}
			if tc.parseErr != "" && !strings.Contains(pe, tc.parseErr) {
				t.Errorf("parse_error = %q, want %s", pe, tc.parseErr)
			}
		})
	}
}
