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
)

// transpile gives the same result for SQL given inline, as a file or on
// stdin, and input with no statements prints nothing and succeeds (#1051).
func TestTranspileSameForEveryInputMode(t *testing.T) {
	inDir(t, t.TempDir())
	cases := []struct {
		name, sql, want string
		fail            bool
	}{
		{name: "empty", sql: ""},
		{name: "blank", sql: "  \n\t\n"},
		{name: "comment only", sql: "/* nothing */"},
		{name: "semicolons", sql: " ; ;"},
		{name: "statement", sql: "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)", want: "CREATE TABLE t (id SERIAL PRIMARY KEY)\n"},
		{name: "leading blank lines", sql: "\n\nSELECT 1", want: "SELECT 1\n"},
		{name: "parse error", sql: "\n\n  SELECT FROM WHERE", fail: true, want: "line 3, column 10"},
	}
	for _, tc := range cases {
		path := writeTemp(t, "q.sql", tc.sql)
		modes := []struct {
			name  string
			stdin *string
			args  []string
		}{
			{"inline", nil, []string{"transpile", "--from", "mysql", "--to", "postgres", tc.sql}},
			{"file", nil, []string{"transpile", "--from", "mysql", "--to", "postgres", path}},
			{"stdin", new(tc.sql), []string{"transpile", "--from", "mysql", "--to", "postgres"}},
			{"stdin -", new(tc.sql), []string{"transpile", "--from", "mysql", "--to", "postgres", "-"}},
		}
		for _, m := range modes {
			t.Run(tc.name+"/"+m.name, func(t *testing.T) {
				res := runCLI(t, m.stdin, m.args...)
				if tc.fail {
					if res.err == nil || !strings.Contains(res.err.Error(), tc.want) {
						t.Fatalf("err = %v, want a failure at %s; stdout %q", res.err, tc.want, res.stdout)
					}
					return
				}
				if res.err != nil || res.stdout != tc.want {
					t.Fatalf("stdout = %q, err = %v; want %q, nil", res.stdout, res.err, tc.want)
				}
			})
		}
	}
	// A path that does not exist is reported as a missing file.
	if res := runCLI(t, nil, "transpile", "missing.sql"); res.err == nil || !strings.Contains(res.err.Error(), "file not found") {
		t.Errorf("missing file: err = %v", res.err)
	}
	if res := runCLI(t, nil, "transpile", "dir/missing.sql"); res.err == nil || !strings.Contains(res.err.Error(), "file not found") {
		t.Errorf("missing file in a directory: err = %v", res.err)
	}
}

// Compact inline SQL that names no file is transpiled even when it has the
// '/', '*', '[' or quote characters of a path, as v1.18.2 did; only an
// argument that is not SQL either is a missing file.
func TestTranspileCompactInlineSQL(t *testing.T) {
	inDir(t, t.TempDir())
	cases := []struct{ from, to, sql, want string }{
		{"sqlserver", "postgres", "SELECT[a]FROM[t]", "SELECT a FROM t\n"},
		{"sqlserver", "postgres", "SELECT*FROM[t]", "SELECT * FROM t\n"},
		{"mysql", "postgres", "SELECT(1)/2", "SELECT (1) * 1.0 / 2\n"}, // MySQL / is decimal division
		{"mysql", "postgres", "SELECT(1)*2", "SELECT (1) * 2\n"},
		{"mysql", "postgres", "SELECT'a/b'", "SELECT 'a/b'\n"},
		{"mysql", "postgres", "SELECT*FROM(SELECT(1))x", "SELECT * FROM (SELECT (1)) x\n"},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			res := runCLI(t, nil, "transpile", "--from", tc.from, "--to", tc.to, tc.sql)
			if res.err != nil || res.stdout != tc.want {
				t.Fatalf("stdout = %q, err = %v; want %q", res.stdout, res.err, tc.want)
			}
		})
	}
	// Neither a file nor SQL that transpiles: both errors are reported. (A
	// plain ? no longer fails: #1059 translates bind parameters.)
	res := runCLI(t, nil, "transpile", "SELECT(a)FROM(t)WHERE(b)=?1")
	if res.err == nil || !strings.Contains(res.err.Error(), "file not found") || !strings.Contains(res.err.Error(), "; as inline SQL: transpile: ") {
		t.Errorf("err = %v, want file not found and the transpile error", res.err)
	}
}
