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

package whitespace_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/whitespace"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Whitespace inside a string or a quoted identifier is part of its value: the
// whitespace rules neither report nor change it.
func TestFixKeepsLiterals(t *testing.T) {
	rules := []linter.Rule{
		whitespace.NewTrailingWhitespaceRule(),
		whitespace.NewMixedIndentationRule(),
		whitespace.NewConsecutiveBlankLinesRule(1),
		whitespace.NewRedundantWhitespaceRule(),
	}
	cases := []struct {
		name, sql string
		dialect   keywords.SQLDialect
	}{
		{"multi-line string", "SELECT 'a  \n\n\n\n\tb  c   \n  d  e' FROM t", ""},
		{"non-ASCII before", "SELECT 'é  日  \n  x  ' AS n, 'y  z' FROM t", ""},
		{"CRLF", "SELECT 'a  \r\n\r\n\r\n\tb  c' FROM t", ""},
		{"dollar quoted", "SELECT $q$select  a  \n\n\n\n\tfrom  $q$", "postgresql"},
		{"quoted identifier", "SELECT \"a  b\" FROM t", ""},
		{"backtick identifier", "SELECT `a  b` FROM t", "mysql"},
		{"bracket identifier", "SELECT [a  b] FROM t", "sqlserver"},
		{"backslash escape", `SELECT 'it\'s  fine' FROM t`, "mysql"},
		{"prefixed string", "SELECT N'a  \n  b' FROM t", "sqlserver"},
		{"untokenizable", "SELECT 'a  \n\n\n\n\tb  ", ""},
	}
	for _, c := range cases {
		for _, rule := range rules {
			if da, ok := rule.(linter.DialectAware); ok {
				rule = da.WithDialect(c.dialect)
			} else {
				t.Fatalf("%s is not dialect aware", rule.ID())
			}
			got, err := rule.Fix(c.sql, nil)
			if err != nil || got != c.sql {
				t.Errorf("%s %s: Fix = %q, %v; want the input %q", c.name, rule.ID(), got, err, c.sql)
			}
			if c.name == "untokenizable" {
				continue // reported, but not fixed
			}
			found, err := rule.Check(linter.NewContext(c.sql, "t.sql"))
			if err != nil || len(found) != 0 {
				t.Errorf("%s %s: Check = %v, %v; want none", c.name, rule.ID(), found, err)
			}
		}
	}
}

// Code around a literal is still fixed, also after one that spans lines.
func TestFixAroundLiterals(t *testing.T) {
	sql := "SELECT  'a  \n\tb'  AS  c,   \n\n\n\n\td  FROM  t  "
	want := "SELECT 'a  \n\tb' AS c,\n\n    d FROM t"
	for _, rule := range []linter.Rule{
		whitespace.NewTrailingWhitespaceRule(),
		whitespace.NewMixedIndentationRule(),
		whitespace.NewConsecutiveBlankLinesRule(1),
		whitespace.NewRedundantWhitespaceRule(),
	} {
		var err error
		if sql, err = rule.Fix(sql, nil); err != nil {
			t.Fatal(err)
		}
	}
	// The trailing double space collapses before L001 would see it.
	if sql != want {
		t.Errorf("got %q, want %q", sql, want)
	}
}
