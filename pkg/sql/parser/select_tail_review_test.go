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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Dialect gates of the FROM (t1, t2) list and GROUP BY DISTINCT.
func TestSelectTailDialectGates(t *testing.T) {
	cases := []struct {
		dialect keywords.SQLDialect
		sql     string
		ok      bool
	}{
		{keywords.DialectMySQL, `SELECT * FROM (t1, t2)`, true},
		{keywords.DialectMariaDB, `SELECT * FROM (t1, t2)`, true},
		{keywords.DialectPostgreSQL, `SELECT * FROM (t1, t2)`, false},
		{keywords.DialectSQLServer, `SELECT * FROM (t1, t2)`, false},
		{keywords.DialectClickHouse, `SELECT * FROM (t1, t2)`, false},
		{keywords.DialectPostgreSQL, `SELECT a FROM t GROUP BY DISTINCT a`, true},
		{keywords.DialectMySQL, `SELECT a FROM t GROUP BY DISTINCT a`, false},
		{keywords.DialectSQLServer, `SELECT a FROM t GROUP BY DISTINCT a`, false},
		{keywords.DialectPostgreSQL, `VALUES (1) UNION VALUES (2) ORDER BY 1`, true},
		{keywords.DialectPostgreSQL, `VALUES (1) UNION ALL VALUES (2) ORDER BY 1 DESC LIMIT 1`, true},
		{keywords.DialectClickHouse, `SELECT * FROM {db:Identifier}.{t:Identifier}`, true},
		{keywords.DialectClickHouse, `SELECT * FROM {db:Identifier}.t x`, true},
		{keywords.DialectOracle, `SELECT * FROM t1 a PARTITION BY (c) RIGHT OUTER JOIN t2 ON a.x = t2.x`, true},
	}
	for _, tc := range cases {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect)
			if (err == nil) != tc.ok {
				t.Fatalf("ok = %v, want %v (err %v)", err == nil, tc.ok, err)
			}
			if err != nil {
				return
			}
			defer ast.ReleaseAST(tree)
			again, err := gosqlx.ParseWithDialect(tree.SQL(), tc.dialect)
			if err != nil {
				t.Fatalf("reparse %q: %v", tree.SQL(), err)
			}
			ast.ReleaseAST(again)
		})
	}
}

// A delimited name that only looks like a ClickHouse query parameter keeps
// its delimiters in every dialect.
func TestQuotedNameLookingLikeQueryParameter(t *testing.T) {
	cases := []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectPostgreSQL, `SELECT * FROM "{a:b}"`},
		{keywords.DialectPostgreSQL, `SELECT * FROM "{a:Int8}" x`},
		{keywords.DialectMySQL, "SELECT * FROM `{a:Int8}` x"},
		{keywords.DialectClickHouse, `SELECT * FROM "{a:b}"`},
	}
	for _, tc := range cases {
		t.Run(tc.sql, func(t *testing.T) {
			out, err := gosqlx.FormatWithDialect(tc.sql, gosqlx.DefaultFormatOptions(), tc.dialect)
			if err != nil {
				t.Fatalf("format: %v", err)
			}
			if !strings.Contains(out, "{a:") || strings.Contains(strings.ReplaceAll(out, "\n", " "), "FROM {a:") {
				t.Errorf("delimiters lost: %q", out)
			}
		})
	}
}
