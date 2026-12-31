// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package parser_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// duckDBCorpus reads one of the statement lists of pkg/gosqlx/testdata, which
// were checked against DuckDB itself.
func duckDBCorpus(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "gosqlx", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "# ") {
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		t.Fatalf("%s holds no statement", name)
	}
	return out
}

func duckDBTokens(t *testing.T, sql string) []models.TokenWithSpan {
	t.Helper()
	tkz, err := tokenizer.NewWithDialect(keywords.DialectDuckDB)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		t.Fatalf("tokenize %s: %v", sql, err)
	}
	return tokens
}

func TestDuckDB_StatementLists(t *testing.T) {
	p := parser.NewParser(parser.WithDialect(string(keywords.DialectDuckDB)))
	for _, sql := range duckDBCorpus(t, "duckdb_valid.txt") {
		tree, err := p.ParseFromModelTokens(duckDBTokens(t, sql))
		if err != nil {
			t.Errorf("%s\n  rejected: %v", sql, err)
			continue
		}
		for _, u := range tree.UncheckedStatements() {
			t.Errorf("%s\n  %s is reported as not checked", sql, u.Kind)
		}
		ast.ReleaseAST(tree)
	}
	for _, sql := range duckDBCorpus(t, "duckdb_invalid.txt") {
		tkz, err := tokenizer.NewWithDialect(keywords.DialectDuckDB)
		if err != nil {
			t.Fatal(err)
		}
		tokens, err := tkz.Tokenize([]byte(sql))
		if err != nil {
			continue
		}
		if tree, err := p.ParseFromModelTokens(tokens); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("accepted: %s", sql)
		}
	}
}

// TestDuckDB_DamagedStatements cuts every valid statement short after each of
// its tokens, and leaves out each token in turn. The parser must reject the
// rest or read it as a statement whose SQL() it reads again; it must never
// panic or lose track of its scratch state.
func TestDuckDB_DamagedStatements(t *testing.T) {
	p := parser.NewParser(parser.WithDialect(string(keywords.DialectDuckDB)))
	check := func(tokens []models.TokenWithSpan, sql, damage string, i int) (rejected bool) {
		tree, err := p.ParseFromModelTokens(tokens)
		if err != nil {
			return true
		}
		out := tree.SQL()
		ast.ReleaseAST(tree)
		tree, err = p.ParseFromModelTokens(duckDBTokens(t, out))
		if err != nil {
			t.Errorf("%s\n  %s token %d: wrote %s\n  which is rejected: %v", sql, damage, i, out, err)
			return false
		}
		ast.ReleaseAST(tree)
		return false
	}
	rejected := 0
	for _, sql := range duckDBCorpus(t, "duckdb_valid.txt") {
		tokens := duckDBTokens(t, sql)
		eof := len(tokens) - 1
		for i := 1; i < eof; i++ {
			short := append(tokens[:i:i], tokens[eof])
			if check(short, sql, "cut before", i) {
				rejected++
			}
			without := append(tokens[:i:i], tokens[i+1:]...)
			if check(without, sql, "without", i) {
				rejected++
			}
		}
	}
	if rejected == 0 {
		t.Error("no damaged statement was rejected")
	}
}

// TestDuckDB_StringParts checks string literals on successive lines, which
// are one literal.
func TestDuckDB_StringParts(t *testing.T) {
	p := parser.NewParser(parser.WithDialect(string(keywords.DialectDuckDB)))
	tree, err := p.ParseFromModelTokens(duckDBTokens(t, "SELECT 'a'\n  'b'\n'c'"))
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if got := tree.SQL(); got != "SELECT 'abc'" {
		t.Errorf("got %s", got)
	}
}

// Struct fields may follow a column name that already has the most parts a
// qualified name can have.
func TestDuckDB_LongFieldPath(t *testing.T) {
	for _, sql := range []string{"SELECT a.b.c.d.e.f FROM t", "SELECT a.b.c.d.e.f.g.h FROM t"} {
		tree, err := parser.ParseWithDialect(sql, keywords.DialectDuckDB)
		if err != nil {
			t.Errorf("%s: %v", sql, err)
			continue
		}
		ast.ReleaseAST(tree)
	}
}
