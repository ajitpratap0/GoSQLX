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
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// TestWithoutStatementChecks pins that the option only silences the Unchecked
// marks, and that a pooled parser does not keep it.
func TestWithoutStatementChecks(t *testing.T) {
	count := func(p *parser.Parser, sql string) int {
		t.Helper()
		tkz := tokenizer.GetTokenizer()
		defer tokenizer.PutTokenizer(tkz)
		tokens, err := tkz.Tokenize([]byte(sql))
		if err != nil {
			t.Fatalf("Tokenize(%q): %v", sql, err)
		}
		tree, err := p.ParseFromModelTokens(tokens)
		if err != nil {
			t.Fatalf("Parse(%q): %v", sql, err)
		}
		defer ast.ReleaseAST(tree)
		return len(tree.UncheckedStatements())
	}
	for _, c := range []struct {
		dialect, sql  string
		checked, skip int
	}{
		{"mysql", "LOAD DATA nonsense", 1, 0},
		{"mysql", "SET a b c", 1, 0},
		{"mysql", "SHOW TABLES", 0, 0},
		{"mysql", "CREATE PROCEDURE p() BEGIN SELEC 1; END", 1, 1}, // procedural code is still reported
	} {
		p := parser.GetParser()
		p.ApplyOptions(parser.WithDialect(c.dialect), parser.WithoutStatementChecks())
		if got := count(p, c.sql); got != c.skip {
			t.Errorf("%q without checks: %d unchecked, want %d", c.sql, got, c.skip)
		}
		parser.PutParser(p)
		p = parser.GetParser()
		p.ApplyOptions(parser.WithDialect(c.dialect))
		if got := count(p, c.sql); got != c.checked {
			t.Errorf("%q: %d unchecked, want %d", c.sql, got, c.checked)
		}
		parser.PutParser(p)
	}
}
