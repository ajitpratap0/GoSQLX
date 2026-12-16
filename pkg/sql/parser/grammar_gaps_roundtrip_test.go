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

package parser_test

import (
	"sort"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// TestGrammarGapRoundTrip checks every accepted form of the #1048 gate grid
// in each dialect that accepts it: SQL() reparses to the same text, the
// formatter output reparses, the fingerprint is stable, and the transpiler
// keeps the form in its own dialect and, across the dialects it checks,
// either refuses or emits SQL the target parses.
func TestGrammarGapRoundTrip(t *testing.T) {
	forms := parser.GrammarGapForms()
	sqls := make([]string, 0, len(forms))
	for s := range forms {
		sqls = append(sqls, s)
	}
	sort.Strings(sqls)
	// The targets the transpiler checks its output against (generic,
	// BigQuery and Redshift output is best effort and is not re-parsed).
	checked := []keywords.SQLDialect{
		keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLServer, keywords.DialectOracle, keywords.DialectSQLite,
		keywords.DialectSnowflake, keywords.DialectClickHouse,
	}
	for _, sql := range sqls {
		for _, d := range forms[sql] {
			t.Run(string(d)+"/"+sql, func(t *testing.T) {
				first := render(t, sql, d)
				if second := render(t, first, d); second != first {
					t.Fatalf("SQL() not stable:\n first: %s\nsecond: %s", first, second)
				}

				tree, err := parser.ParseWithDialect(sql, d)
				if err != nil {
					t.Fatal(err)
				}
				opts := ast.ReadableStyle()
				opts.Dialect = string(d)
				formatted, err := formatter.FormatASTChecked(tree, opts)
				ast.ReleaseAST(tree)
				if err != nil {
					t.Fatalf("format: %v", err)
				}
				if tree2, err := parser.ParseWithDialect(formatted, d); err != nil {
					t.Fatalf("formatted output does not reparse: %v\n%s", err, formatted)
				} else {
					ast.ReleaseAST(tree2)
				}

				fp1, err1 := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Dialect: d})
				fp2, err2 := fingerprint.FingerprintWithOptions(" "+sql+"\n", fingerprint.Options{Dialect: d})
				if err1 != nil || err2 != nil || fp1 != fp2 {
					t.Fatalf("fingerprint not stable: %q %v / %q %v", fp1, err1, fp2, err2)
				}

				if _, err := transpiler.Transpile(sql, d, d); err != nil {
					t.Fatalf("same-dialect transpile: %v", err)
				}
				for _, to := range checked {
					if to == d {
						continue
					}
					out, err := transpiler.Transpile(sql, d, to)
					if err != nil {
						continue // refused
					}
					if tree3, err := parser.ParseWithDialect(out, to); err != nil {
						t.Errorf("transpile to %s emitted SQL it rejects: %v\n%s", to, err, out)
					} else {
						ast.ReleaseAST(tree3)
					}
				}
			})
		}
	}
}

func render(t *testing.T, sql string, d keywords.SQLDialect) string {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, d)
	if err != nil {
		t.Fatalf("parse %q: %v", sql, err)
	}
	defer ast.ReleaseAST(tree)
	return tree.SQL()
}
