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
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/dialectnames"
	"github.com/ajitpratap0/GoSQLX/pkg/config"
	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/highlight"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// Every dialect name that some entry point accepted before the resolvers
// were unified resolves, to the same canonical dialect, through every library
// entry point that takes a dialect name: the alias table is the union.
func TestDialectAliasUnionLibraryEntryPoints(t *testing.T) {
	const sql = "SELECT a, b FROM t WHERE a = 'x' ORDER BY b"
	const script = "SELECT 1; SELECT 'a;b'; SELECT 2"
	for _, n := range dialectnames.Accepted {
		t.Run(n.Name, func(t *testing.T) {
			name := n.Name
			canon := keywords.SQLDialect(n.Canonical)

			if d, err := keywords.ResolveDialect(name); err != nil || d != canon {
				t.Errorf("keywords.ResolveDialect = %q, %v; want %q", d, err, canon)
			}
			if d := dialect.Parse(name); d.String() != n.Canonical {
				t.Errorf("dialect.Parse = %q; want %q", d, canon)
			}
			if got, want := gosqlx.SplitStatements(script, name), gosqlx.SplitStatements(script, n.Canonical); !reflect.DeepEqual(got, want) {
				t.Errorf("SplitStatements = %q; want %q", got, want)
			}

			tkz := tokenizer.GetTokenizer()
			tkz.SetDialect(keywords.SQLDialect(name))
			gotTok := tkz.Dialect()
			tokenizer.PutTokenizer(tkz)
			if gotTok != canon {
				t.Errorf("Tokenizer.SetDialect: Dialect() = %q; want %q", gotTok, canon)
			}
			if p := parser.NewParser(parser.WithDialect(name)); p.Dialect() != n.Canonical {
				t.Errorf("parser.WithDialect: Dialect() = %q; want %q", p.Dialect(), canon)
			}
			if err := parser.ValidateWithDialect(sql, keywords.SQLDialect(name)); err != nil {
				t.Errorf("parser.ValidateWithDialect: %v", err)
			}

			tree, err := gosqlx.ParseWithDialect(sql, keywords.SQLDialect(name))
			if err != nil {
				t.Errorf("gosqlx.ParseWithDialect: %v", err)
			} else {
				ast.ReleaseAST(tree)
			}
			if _, err := gosqlx.ParseTree(t.Context(), sql, gosqlx.WithDialect(name)); err != nil {
				t.Errorf("ParseTree WithDialect: %v", err)
			}
			wantFmt, err := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), canon)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), keywords.SQLDialect(name)); err != nil || got != wantFmt {
				t.Errorf("FormatWithDialect = %q, %v; want %q", got, err, wantFmt)
			}
			if _, err := gosqlx.LintWithDialect(sql, keywords.SQLDialect(name)); err != nil {
				t.Errorf("LintWithDialect: %v", err)
			}
			wantFP, err := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Dialect: canon})
			if err != nil {
				t.Fatal(err)
			}
			if got, err := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Dialect: keywords.SQLDialect(name)}); err != nil || got != wantFP {
				t.Errorf("fingerprint = %q, %v; want %q", got, err, wantFP)
			}
			wantTr, err := transpiler.Transpile(sql, canon, canon)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := transpiler.Transpile(sql, keywords.SQLDialect(name), keywords.SQLDialect(name)); err != nil || got != wantTr {
				t.Errorf("transpiler.Transpile = %q, %v; want %q", got, err, wantTr)
			}
			if got, want := highlight.Spans(sql, highlight.WithDialect(keywords.SQLDialect(name))), highlight.Spans(sql, highlight.WithDialect(canon)); !reflect.DeepEqual(got, want) {
				t.Errorf("highlight.Spans differ from %q", canon)
			}
			cfg := config.DefaultConfig()
			cfg.Validation.Dialect = name
			if err := cfg.Validate(); err != nil {
				t.Errorf("config.Validate: %v", err)
			}
		})
	}
}
