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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
)

// TestFormatSQL_Describe checks that DESCRIBE / DESC statements, with and
// without an object kind, format and keep their keyword, kind and name.
func TestFormatSQL_Describe(t *testing.T) {
	tests := []struct {
		dialect, in, want string
	}{
		{"mariadb", "DESCRIBE orders", "DESCRIBE orders"},
		{"mysql", "desc orders", "DESC orders"},
		{"snowflake", "DESCRIBE TABLE orders;", "DESCRIBE TABLE orders"},
		{"snowflake", "DESC VIEW v", "DESC VIEW v"},
		{"snowflake", "DESC STAGE s", "DESC STAGE s"},
		{"clickhouse", "DESCRIBE TABLE events", "DESCRIBE TABLE events"},
		{"clickhouse", "DESC events", "DESC events"},
		{"", "DESCRIBE users", "DESCRIBE users"},
	}
	for _, tc := range tests {
		t.Run(tc.dialect+"/"+tc.in, func(t *testing.T) {
			opts := CLIFormatterOptions{Compact: true, Uppercase: true, Dialect: tc.dialect}
			out, err := formatWith(tc.in, opts)
			if err != nil {
				t.Fatalf("formatSQL(%q): %v", tc.in, err)
			}
			if got := strings.TrimSuffix(strings.TrimSpace(out), ";"); !strings.EqualFold(got, tc.want) {
				t.Fatalf("formatSQL(%q) = %q, want %q", tc.in, got, tc.want)
			}
			// A statement after DESCRIBE is not lost with it.
			out, err = formatWith(tc.in+";\nSELECT 1;", opts)
			if err != nil {
				t.Fatalf("formatSQL with trailing statement: %v", err)
			}
			if !strings.Contains(out, "SELECT 1") {
				t.Fatalf("trailing statement lost: %q", out)
			}
			assertRoundTrip(t, tc.in, out[:strings.Index(out, "SELECT")], tc.dialect)
		})
	}
}

// TestFormatSQL_DelimiterScripts checks that MySQL/MariaDB scripts with
// DELIMITER directives format: the directives stay, each statement keeps the
// terminator in force, and the output is stable.
func TestFormatSQL_DelimiterScripts(t *testing.T) {
	tests := []struct{ name, in, tail string }{
		{"dollar", "DELIMITER $$\nCREATE PROCEDURE p() BEGIN SELECT 1; SELECT 2; END$$\nDELIMITER ;\nselect a from t;\n", "SELECT a"},
		{"slashes", "DELIMITER //\nCREATE PROCEDURE p() BEGIN SELECT 1; END //\nselect 2 //\nDELIMITER ;\nselect 3;\n", "SELECT 3"},
	}
	for _, d := range []string{"mysql", "mariadb"} {
		for _, tc := range tests {
			t.Run(d+"/"+tc.name, func(t *testing.T) {
				opts := CLIFormatterOptions{IndentSize: 2, Uppercase: true, Dialect: d}
				out, err := formatWith(tc.in, opts)
				if err != nil {
					t.Fatalf("formatSQL: %v", err)
				}
				var dirs []string
				for _, line := range strings.Split(out, "\n") {
					if strings.HasPrefix(line, "DELIMITER ") {
						dirs = append(dirs, line)
					}
				}
				var want []string
				for _, line := range strings.Split(tc.in, "\n") {
					if strings.HasPrefix(line, "DELIMITER ") {
						want = append(want, line)
					}
				}
				if strings.Join(dirs, "|") != strings.Join(want, "|") {
					t.Fatalf("directives = %q, want %q\n%s", dirs, want, out)
				}
				if !strings.Contains(out, tc.tail) {
					t.Fatalf("statement after DELIMITER ; not formatted:\n%s", out)
				}
				again, err := formatWith(out, opts)
				if err != nil {
					t.Fatalf("formatted output does not format again: %v\n%s", err, out)
				}
				if again != out {
					t.Fatalf("not idempotent:\nfirst:\n%s\nsecond:\n%s", out, again)
				}
			})
		}
	}
}

// A statement ending in a line comment must not have its terminator written
// inside the comment.
func TestFormatSQL_DelimiterScriptTrailingLineComment(t *testing.T) {
	for _, tc := range []struct{ name, in string }{
		{"semicolon", "DELIMITER ;\nselect 1 -- trailing\n;select 2"},
		{"slashes", "DELIMITER //\nselect 1 -- trailing\n//"},
		{"hash", "DELIMITER $$\nselect 1 # trailing\n$$"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := formatWith(tc.in, CLIFormatterOptions{Uppercase: true, Dialect: "mysql"})
			if err != nil {
				t.Fatalf("format: %v", err)
			}
			for _, line := range strings.Split(out, "\n") {
				if (strings.Contains(line, "-- trailing") || strings.Contains(line, "# trailing")) &&
					(strings.HasSuffix(line, ";") || strings.HasSuffix(line, "//") || strings.HasSuffix(line, "$$")) {
					t.Fatalf("terminator inside comment: %q", out)
				}
			}
			// The output splits into the same statements as the input.
			count := func(sql string) int {
				n := 0
				for _, part := range gosqlx.SplitScript(sql, "mysql") {
					if !part.Directive {
						n++
					}
				}
				return n
			}
			if count(tc.in) != count(out) {
				t.Fatalf("statement count changed %d -> %d:\n%s", count(tc.in), count(out), out)
			}
		})
	}
}
