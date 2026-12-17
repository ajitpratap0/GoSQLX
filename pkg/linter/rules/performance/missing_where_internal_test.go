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

package performance

import (
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// missingWhereByWalk is the walk-only L017 check: every statement is walked
// with outermostSelects and each unbounded SELECT found is reported. Check
// must return exactly this, whether or not it takes the top-level fast path.
func missingWhereByWalk(t *testing.T, r *MissingWhereRule, ctx *linter.Context) []linter.Violation {
	t.Helper()
	collect := &outermostSelects{}
	for _, stmt := range ctx.AST.Statements {
		if err := ast.Walk(collect, stmt); err != nil {
			t.Fatalf("walk: %v", err)
		}
	}
	var out []linter.Violation
	for _, sel := range collect.found {
		if unbounded(sel) {
			out = append(out, r.violation(sel))
		}
	}
	return out
}

func TestMissingWhereFastPathMatchesWalk(t *testing.T) {
	cases := []string{
		"SELECT a FROM t",
		"SELECT a FROM t; SELECT b FROM u WHERE b = 1; SELECT c FROM v",
		"SELECT a FROM t LIMIT 5",
		"SELECT 1",
		"SELECT id FROM (SELECT id, name FROM users) t WHERE id = 1",
		"SELECT id FROM (SELECT id, name FROM users) t",
		"SELECT a FROM t; SELECT id FROM (SELECT id FROM users) x WHERE id = 1",
		"WITH c AS (SELECT * FROM users) SELECT * FROM c",
		"WITH c AS (SELECT * FROM users) SELECT * FROM c WHERE id = 1",
		"SELECT a FROM t UNION SELECT b FROM u",
		"SELECT a FROM t WHERE a IN (SELECT b FROM u)",
		"SELECT a, (SELECT max(b) FROM u) FROM t",
		"SELECT a FROM t; SELECT b, (SELECT max(c) FROM u) FROM v",
		"SELECT a FROM t; SELECT * FROM (SELECT * FROM u) x; SELECT d FROM w",
		"SELECT a FROM t WHERE EXISTS (SELECT 1 FROM u)",
		"INSERT INTO t SELECT a FROM u",
		"INSERT INTO t SELECT a FROM u; SELECT a FROM t",
		"UPDATE t SET a = 1",
		"DELETE FROM t",
		"SELECT * FROM a JOIN (SELECT * FROM b) x ON a.id = x.id",
		"SELECT * FROM (SELECT * FROM (SELECT * FROM t) y) x",
		"SELECT a FROM t FETCH FIRST 3 ROWS ONLY",
		"CREATE VIEW v AS SELECT a FROM t",
	}
	r := NewMissingWhereRule()
	for _, sql := range cases {
		t.Run(sql, func(t *testing.T) {
			tkz := tokenizer.GetTokenizer()
			defer tokenizer.PutTokenizer(tkz)
			tokens, err := tkz.Tokenize([]byte(sql))
			if err != nil {
				t.Fatalf("tokenize: %v", err)
			}
			p := parser.NewParser()
			defer p.Release()
			tree, err := p.ParseFromModelTokens(tokens)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			ctx := linter.NewContext(sql, "<test>")
			ctx.WithTokens(tokens)
			ctx.WithAST(tree, nil)

			got, err := r.Check(ctx)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			want := missingWhereByWalk(t, r, ctx)
			if len(got) == 0 && len(want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("Check = %+v\nwalk  = %+v", got, want)
			}
		})
	}
}
