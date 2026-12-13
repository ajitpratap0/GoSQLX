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

package gosqlx_test

import (
	"context"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Input with no statements (blank, comment-only, ";"-only) is valid with zero
// statements on every library entry point: Validate accepts it, the Parse
// family returns an empty AST, Format returns "" for blank input and the
// comments verbatim otherwise, and Analyze returns an empty report.
func TestNoStatementInputIsValidEverywhere(t *testing.T) {
	cases := []struct{ sql, formatted string }{
		{"", ""},
		{"  \n\t", ""},
		{"-- note\n", "-- note\n"},
		{"/* c */", "/* c */"},
		{";", ";"},
		{" ; ;", " ; ;"},
		{"-- c\n;", "-- c\n;"},
	}
	empty := func(t *testing.T, name string, tree *ast.AST, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s: error %v", name, err)
			return
		}
		if tree == nil || len(tree.Statements) != 0 {
			t.Errorf("%s: %v, want zero statements", name, tree)
		}
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			if err := gosqlx.Validate(tc.sql); err != nil {
				t.Errorf("Validate: %v", err)
			}
			tree, err := gosqlx.Parse(tc.sql)
			empty(t, "Parse", tree, err)
			tree, err = gosqlx.ParseBytes([]byte(tc.sql))
			empty(t, "ParseBytes", tree, err)
			tree, err = gosqlx.ParseWithContext(context.Background(), tc.sql)
			empty(t, "ParseWithContext", tree, err)
			tree, err = gosqlx.ParseWithDialect(tc.sql, keywords.DialectMySQL)
			empty(t, "ParseWithDialect", tree, err)
			if pt, err := gosqlx.ParseTree(context.Background(), tc.sql, gosqlx.WithDialect("postgresql")); err != nil || pt == nil {
				t.Errorf("ParseTree: %v, %v", pt, err)
			}
			for _, d := range []keywords.SQLDialect{"", keywords.DialectSQLServer} {
				out, err := gosqlx.FormatWithDialect(tc.sql, gosqlx.DefaultFormatOptions(), d)
				if err != nil || out != tc.formatted {
					t.Errorf("Format(%q) = %q, %v; want %q", d, out, err, tc.formatted)
				}
			}
			res, err := gosqlx.Analyze(tc.sql)
			if err != nil || res == nil || len(res.Suggestions) != 0 || res.Score != 100 {
				t.Errorf("Analyze = %+v, %v; want an empty report", res, err)
			}
		})
	}
	// Statement text and tokenizer errors are still errors.
	for _, bad := range []string{"SELECT", "\v", "; SELECT FROM"} {
		if err := gosqlx.Validate(bad); err == nil {
			t.Errorf("Validate(%q) accepted invalid input", bad)
		}
		if _, err := gosqlx.Format(bad, gosqlx.DefaultFormatOptions()); err == nil {
			t.Errorf("Format(%q) accepted invalid input", bad)
		}
	}
}
