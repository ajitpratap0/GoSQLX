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

package transpiler

import "testing"

// TestCheckBigQueryNames checks that only delimited names are inspected: the
// text of strings and comments may hold anything, and must not hide a name
// that follows it.
func TestCheckBigQueryNames(t *testing.T) {
	ok := []string{
		"", "SELECT 1", "SELECT `a b`, `c#d`, `e--f`, `g\"h`, `i'j`",
		"'`a.b`', `c`", "\"`a.b`\", `c`", "'it\\'s `a.b`', `c`", "r'`a.b\\'`', `c`",
		"'''it's `a.b`''', `c`", "\"\"\"say \"`a.b`\"\"\"\", `c`", "'', `c`",
		"# `a.b`\n`c`", "-- `a.b`\n`c`", "/* `a.b` */ `c`", "/**/ `c`",
		"`c` # it's `a.b`", "`c` -- `a.b`", "`c` /* `a.b`", "`c` '`a.b`",
		"a.b, a - b, a / b, `c`",
	}
	for _, out := range ok {
		if err := checkBigQueryNames(out); err != nil {
			t.Errorf("%q: unexpected error: %v", out, err)
		}
	}
	bad := []string{
		"`a.b`", "`a``b`", "`a\\b`", "`a\nb`", "`a.b", "`c`.`a.b`",
		"'it\\'s', `a.b`", "'\\\\', `a.b`", "'''it's''', `a.b`", "'', `a.b`", "\"it's\", `a.b`",
		"# it's\n`a.b`", "-- it's\n`a.b`", "/* it's */`a.b`", "a - b / c `a.b`",
		"``", "`c`, `` FROM t", "'', ``",
	}
	for _, out := range bad {
		if checkBigQueryNames(out) == nil {
			t.Errorf("%q: want an error", out)
		}
	}
}
