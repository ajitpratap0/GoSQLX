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

package parser

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestJSONClauses(t *testing.T) {
	f := openSourceNode[*ast.FunctionCall](t, keywords.DialectPostgreSQL, `SELECT json_value(js FORMAT JSON, '$.a' PASSING a AS "X", b AS y RETURNING int DEFAULT x + 1 ON EMPTY ERROR ON ERROR)`)
	x := f.Extras
	if x == nil || len(x.Passing) != 2 || len(x.Tail) != 3 || len(f.Children()) != 7 {
		t.Fatal(f.SQL())
	}
	if a, ok := x.Passing[0].(*ast.AliasedExpression); !ok || a.Alias != "X" || a.AliasQuote == 0 || len(a.Children()) != 1 {
		t.Errorf("binding %#v", a)
	}
	if r, ok := x.Tail[0].(*ast.KeywordArgument); !ok || r.Keyword != "RETURNING" || !strings.EqualFold(r.TypeName, "int") {
		t.Errorf("returning %#v", r)
	}
	if h, ok := x.Tail[1].(*ast.JSONBehavior); !ok || h.Action != "DEFAULT" || h.Target != "EMPTY" || len(h.Children()) != 1 || h.Default == nil {
		t.Errorf("handler %#v", h)
	}
	if v, ok := f.Arguments[0].(*ast.JSONFormat); !ok || len(v.Children()) != 1 {
		t.Errorf("format %#v", v)
	}
	q := openSourceNode[*ast.SubqueryExpression](t, keywords.DialectPostgreSQL, "SELECT json_array(SELECT a FROM t ORDER BY a RETURNING jsonb)")
	if !q.Bare || q.Subquery == nil {
		t.Fatal(q.SQL())
	}
}

func TestJSONXMLGates(t *testing.T) {
	pg, ora, ms, my := keywords.DialectPostgreSQL, keywords.DialectOracle, keywords.DialectSQLServer, keywords.DialectMySQL
	for _, tc := range []struct {
		sql     string
		allowed []keywords.SQLDialect
	}{
		{`SELECT JSON_QUERY(d, '$' OMIT QUOTES)`, []keywords.SQLDialect{pg}},
		{`SELECT JSON_VALUE(d, '$' PASSING b AS "x")`, []keywords.SQLDialect{pg, ora}},
		{`SELECT JSON_ARRAY(a FORMAT JSON, b)`, []keywords.SQLDialect{pg, ora}},
		{`SELECT JSON_EXISTS(d, '$' UNKNOWN ON ERROR)`, []keywords.SQLDialect{pg}},
		{`SELECT JSON_ARRAY(SELECT a FROM t RETURNING jsonb)`, []keywords.SQLDialect{pg}},
		{`SELECT JSON('[]' FORMAT JSON ENCODING UTF8)`, []keywords.SQLDialect{pg}},
		{`SELECT JSON_ARRAYAGG(a NULL ON NULL)`, []keywords.SQLDialect{pg, ora, ms, keywords.DialectGeneric}},
		{`SELECT JSON_VALUE(d, '$' RETURNING SIGNED NULL ON EMPTY ERROR ON ERROR)`, []keywords.SQLDialect{pg, ora, my, keywords.DialectGeneric}},
		{`SELECT JSON_VALUE(d,'$' WITH WRAPPER)`, nil},
		{`SELECT JSON_QUERY(d,'$' WITHOUT CONDITIONAL WRAPPER)`, nil},
		{`SELECT JSON_EXISTS(d,'$' RETURNING INT)`, nil},
		{`SELECT JSON_VALUE(d,'$' PASSING a)`, nil},
		{`SELECT JSON_VALUE(d,'$' NULL ON ERROR NULL ON ERROR)`, nil},
		{`SELECT JSON_QUERY(d,'$' ABSENT ON NULL)`, nil},
		{`SELECT JSON_ARRAY(a WITH UNIQUE KEYS)`, nil},
		{`SELECT JSON_OBJECT('a': 1 FORMAT JSON ENCODING bogus)`, nil},
	} {
		for _, d := range gateDialects {
			tree, err := ParseWithDialect(tc.sql, d)
			if tree != nil {
				ast.ReleaseAST(tree)
			}
			if (err == nil) != slices.Contains(tc.allowed, d) {
				t.Errorf("%s %s: accepted=%v, err=%v", d, tc.sql, err == nil, err)
			}
		}
	}
}
