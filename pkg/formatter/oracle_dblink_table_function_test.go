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

package formatter

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// TestFormatASTOracleTableFunctionDBLink checks the renderer for every keyword
// case: the lower-case path renders the function call through its own writer,
// and must keep the "@link" of FROM pkg.f@remote_db(1) too.
func TestFormatASTOracleTableFunctionDBLink(t *testing.T) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	toks, err := tkz.Tokenize([]byte("SELECT * FROM pkg.f@remote_db(1) x"))
	if err != nil {
		t.Fatal(err)
	}
	p := parser.NewParser(parser.WithDialect(string(keywords.DialectOracle)))
	defer p.Release()
	tree, err := p.ParseFromModelTokens(toks)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	for _, tc := range []struct {
		kc   ast.KeywordCase
		want string
	}{
		{ast.KeywordUpper, "SELECT *\nFROM pkg.f@remote_db(1) x"},
		{ast.KeywordLower, "select *\nfrom pkg.f@remote_db(1) x"},
	} {
		opts := ast.CompactStyle()
		opts.NewlinePerClause = true
		opts.KeywordCase = tc.kc
		if got := FormatAST(tree, opts); got != tc.want {
			t.Errorf("KeywordCase %v: %q, want %q", tc.kc, got, tc.want)
		}
	}
}
