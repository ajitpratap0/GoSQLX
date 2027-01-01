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

package ast_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// bareNameDialects lists the words a dialect does not reserve: the parser takes
// them as plain names there although other dialects reject them. SQL() still
// quotes them, which every dialect reads back as the same name.
var bareNameDialects = map[string][]keywords.SQLDialect{
	"CURRENT": {keywords.DialectMySQL, keywords.DialectMariaDB},
	"END":     {keywords.DialectMySQL, keywords.DialectMariaDB},
	"ROW":     {keywords.DialectMariaDB},
}

// bareFunctionDialects lists the keywords a dialect calls as functions
// (ClickHouse like(s, p) and ilike(s, p), Snowflake FILTER(array, lambda)).
// Other dialects still require delimiters. The parser retains the bare
// spelling of dialect-specific calls using FunctionExtras.BareName.
var bareFunctionDialects = map[string][]keywords.SQLDialect{
	"LIKE":   {keywords.DialectClickHouse, keywords.DialectSnowflake, keywords.DialectSQLite},
	"ILIKE":  {keywords.DialectClickHouse, keywords.DialectSnowflake},
	"AND":    {keywords.DialectClickHouse},
	"OR":     {keywords.DialectClickHouse},
	"NOT":    {keywords.DialectClickHouse},
	"ARRAY":  {keywords.DialectClickHouse, keywords.DialectRedshift},
	"FILTER": {keywords.DialectSnowflake},
	// ClickHouse reads explain(1) as a call; only (EXPLAIN SELECT ...) is a
	// query there.
	"EXPLAIN": {keywords.DialectClickHouse},
}

func dialectListed(list []keywords.SQLDialect, d keywords.SQLDialect) bool {
	for _, x := range list {
		if x == d {
			return true
		}
	}
	return false
}

// TestReservedNameWordsRejectedBare guards the static reserved-name list in
// quote_names.go: every word must be rejected bare by the parser in every
// position it is listed for, in every dialect, so quoting it on output always
// reproduces the source. The double-quoted form must parse and its SQL()
// must re-parse. A dialect whose engine does not reserve the word may read it
// bare; the parser marks the name then, and SQL() writes it bare again.
func TestReservedNameWordsRejectedBare(t *testing.T) {
	words := ast.ReservedNameWordsForTest()
	if len(words) == 0 {
		t.Fatal("reserved name word list is empty")
	}
	type form struct {
		name  string
		tmpl  string // %s is the name
		table bool   // only checked for words reserved in table positions
	}
	forms := []form{
		{"from_table", "SELECT a FROM %s", true},
		{"cte_column", "WITH c (%s) AS (SELECT 1) SELECT * FROM c", false},
		{"view_column", "CREATE VIEW v (%s) AS SELECT 1", false},
		// A CTE name takes the same words as a table name.
		{"cte_name", "WITH %s AS (SELECT 1) SELECT * FROM x", true},
	}
	for word, inAll := range words {
		w := strings.ToLower(word)
		for _, f := range forms {
			if f.table && !inAll {
				continue
			}
			for _, d := range quotedRenderDialects {
				bare := fmt.Sprintf(f.tmpl, w)
				if tree, err := gosqlx.ParseWithDialect(bare, d); err == nil {
					// The engine does not reserve the word: the bare
					// spelling must come back bare.
					out := tree.SQL()
					ast.ReleaseAST(tree)
					if !dialectListed(bareNameDialects[word], d) && !strings.EqualFold(out, bare) {
						t.Errorf("%s/%s: bare %q is written as %q", f.name, d, bare, out)
						continue
					}
				}
				quoted := fmt.Sprintf(f.tmpl, `"`+w+`"`)
				tree, err := gosqlx.ParseWithDialect(quoted, d)
				if err != nil {
					t.Errorf("%s/%s: quoted %q does not parse: %v", f.name, d, quoted, err)
					continue
				}
				out := tree.SQL()
				ast.ReleaseAST(tree)
				if !strings.Contains(out, `"`+w+`"`) {
					t.Errorf("%s/%s: SQL() of %q lost the quotes: %s", f.name, d, quoted, out)
				}
				tree2, err := gosqlx.ParseWithDialect(out, d)
				if err != nil {
					t.Errorf("%s/%s: SQL() %q does not re-parse: %v", f.name, d, out, err)
					continue
				}
				ast.ReleaseAST(tree2)
			}
		}
	}
}

// TestKeywordFunctionNames guards keywordFunctionNames in quote_names.go: a
// reserved word the parser accepts bare as a function name must be listed
// (so SQL() keeps IF(a, b, c) bare), unless the call itself records the bare
// spelling (FunctionExtras.BareName), and every other reserved word must be
// rejected bare as a scalar or table function name in every dialect, so the quoted
// "select"(x) that SQL() writes for it is the only spelling that re-parses.
func TestKeywordFunctionNames(t *testing.T) {
	allowed := ast.KeywordFunctionNamesForTest()
	for word, inAll := range ast.ReservedNameWordsForTest() {
		if !inAll {
			continue
		}
		w := strings.ToLower(word)
		parsedAsCall := false
		for _, d := range quotedRenderDialects {
			if dialectListed(bareFunctionDialects[word], d) {
				continue
			}
			// As a scalar function in the select list.
			if tree, err := gosqlx.ParseWithDialect("SELECT "+w+"(1) FROM t", d); err == nil {
				if sel, ok := tree.Statements[0].(*ast.SelectStatement); ok && len(sel.Columns) == 1 {
					if fc, ok := sel.Columns[0].(*ast.FunctionCall); ok && strings.EqualFold(fc.Name, word) && !fc.DialectExtras().BareName {
						parsedAsCall = true
					}
				}
				ast.ReleaseAST(tree)
			}
			// As a table function in FROM.
			if tree, err := gosqlx.ParseWithDialect("SELECT * FROM "+w+"(1)", d); err == nil {
				if sel, ok := tree.Statements[0].(*ast.SelectStatement); ok && len(sel.From) == 1 &&
					sel.From[0].TableFunc != nil && strings.EqualFold(sel.From[0].TableFunc.Name, word) && !sel.From[0].TableFunc.DialectExtras().BareName {
					parsedAsCall = true
				}
				ast.ReleaseAST(tree)
			}
		}
		if parsedAsCall != allowed[word] {
			t.Errorf("%s: parsed bare as a function call = %v, but keywordFunctionNames[%s] = %v", word, parsedAsCall, word, allowed[word])
		}
	}
	for word := range allowed {
		if inAll, ok := ast.ReservedNameWordsForTest()[word]; !ok || !inAll {
			t.Errorf("keywordFunctionNames lists %s, which is not reserved in every name position", word)
		}
	}
}

// TestSharedQueryBareCalls checks the dialect-specific spellings separately
// from the portable keywordFunctionNames table.
func TestSharedQueryBareCalls(t *testing.T) {
	for _, tc := range []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{keywords.DialectClickHouse, "SELECT and(a, b), or(a, b), array(a) FROM t"},
		{keywords.DialectRedshift, "SELECT ARRAY(1, 2)"},
		{keywords.DialectSnowflake, "SELECT LIKE(a, 'x'), ILIKE(a, 'x') FROM t"},
		{keywords.DialectSQLite, "SELECT LIKE('x', a) FROM t"},
	} {
		tree, err := gosqlx.ParseWithDialect(tc.sql, tc.d)
		if err != nil {
			t.Fatal(err)
		}
		if got := tree.SQL(); got != tc.sql {
			t.Errorf("%s: got %q, want %q", tc.d, got, tc.sql)
		}
		ast.ReleaseAST(tree)
	}
}
