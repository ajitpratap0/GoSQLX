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

package bridge

import (
	"encoding/json"
	"testing"
)

// The playground's lint result carries the verdict of `gosqlx lint` (#1051):
// error-severity violations and SQL that does not parse fail; warnings and
// info do not.
func TestLintReportsTheCLIVerdict(t *testing.T) {
	cases := []struct {
		name, sql string
		passed    bool
	}{
		{"clean", "SELECT id FROM users WHERE id = 1", true},
		{"warning", "SELECT id from users WHERE id = 1", true},
		{"info", "SELECT  id FROM users WHERE id = 1", true},
		{"error", "SELECT id\n \tFROM users WHERE id = 1", false},
		{"error rule from L011-L030", "DELETE FROM users", false},
		{"parse error", invalidSQL, false},
		{"empty", "", true},
		{"comment only", "-- c", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := Lint(tc.sql, "postgresql")
			var e, w, i int
			for _, v := range resp.Violations {
				switch v.Severity {
				case "error":
					e++
				case "warning":
					w++
				case "info":
					i++
				}
			}
			if resp.Passed != tc.passed || resp.ErrorCount != e || resp.WarningCount != w || resp.InfoCount != i {
				t.Errorf("Lint(%q) = passed %v, counts %d/%d/%d; want passed %v, counts %d/%d/%d",
					tc.sql, resp.Passed, resp.ErrorCount, resp.WarningCount, resp.InfoCount, tc.passed, e, w, i)
			}
			var raw map[string]any
			if err := json.Unmarshal([]byte(LintJSON(resp)), &raw); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"passed", "error_count", "warning_count", "info_count"} {
				if _, ok := raw[key]; !ok {
					t.Errorf("LintJSON lacks %q: %v", key, raw)
				}
			}
			assertResponseJSON(t, LintJSON(resp), resp)
		})
	}
	if resp := Lint("SELECT 1", "klingon"); resp.Error == "" || resp.Passed {
		t.Errorf("unknown dialect: %+v, want an error and passed false", resp)
	}
}

// Input with no statements transpiles to an empty result, as Format returns
// "" for blank input (#1051).
func TestTranspileNoStatementsIsEmpty(t *testing.T) {
	for _, sql := range []string{"", "  ", "-- c", "/* c */", ";"} {
		if got := Transpile(sql, "clickhouse", "oracle"); got.Error != "" || got.Result != "" {
			t.Errorf("Transpile(%q) = %+v, want an empty result", sql, got)
		}
	}
	if got := Transpile("SELECT a % 3 FROM t", "clickhouse", "oracle"); got.Result != "SELECT MOD(a, 3) FROM t" {
		t.Errorf("Transpile %% to oracle = %+v", got)
	}
}
