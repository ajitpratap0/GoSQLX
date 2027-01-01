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

package transpiler

import (
	goast "go/ast"
	goparser "go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// TestVendorSyntaxPrefilter checks that vendorSyntaxNeeded never skips a
// statement in which checkVendorSyntax would have found something.
func TestVendorSyntaxPrefilter(t *testing.T) {
	for _, from := range []keywords.SQLDialect{dBigQuery, dClickHouse, dOracle, dSnowflake} {
		data, err := os.ReadFile("../formatter/testdata/vendor_guides/" + string(from) + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for sql := range strings.Lines(string(data)) {
			sql = strings.TrimSpace(sql)
			if sql == "" || strings.HasPrefix(sql, "-- ") {
				continue
			}
			tree, err := parser.ParseWithDialectKeepingExecutableComments(sql, from)
			if err != nil {
				t.Errorf("%s: %q: %v", from, sql, err)
				continue
			}
			for _, stmt := range tree.Statements {
				refusal := checkVendorSyntax(stmt, from, dMySQL)
				if refusal == nil {
					continue
				}
				found++
				if _, describe := stmt.(*ast.DescribeStatement); !describe && !vendorSyntaxNeeded(sql, from, dMySQL) {
					t.Errorf("%s: skipped %q, which gives: %v", from, sql, refusal)
				}
			}
		}
		if found < 10 {
			t.Errorf("%s: only %d statements with vendor syntax", from, found)
		}
	}
}

// typeSwitches returns the ast types named in the type switch cases of the
// function name in file.
func typeSwitches(t *testing.T, file, name string) map[string]bool {
	t.Helper()
	parsed, err := goparser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]bool{}
	for _, d := range parsed.Decls {
		fn, ok := d.(*goast.FuncDecl)
		if !ok || fn.Name.Name != name {
			continue
		}
		goast.Inspect(fn.Body, func(n goast.Node) bool {
			sw, ok := n.(*goast.TypeSwitchStmt)
			if !ok {
				return true
			}
			for _, c := range sw.Body.List {
				for _, e := range c.(*goast.CaseClause).List {
					if star, ok := e.(*goast.StarExpr); ok {
						if sel, ok := star.X.(*goast.SelectorExpr); ok {
							types[sel.Sel.Name] = true
						}
					}
				}
			}
			return false // only the outer switch sees the node itself
		})
	}
	if len(types) == 0 {
		t.Fatalf("%s has no type switch in %s", name, file)
	}
	return types
}

// TestVendorTypes checks that vendorTypes names exactly the node types that
// the two checks look at: a type missing there would never reach its check.
func TestVendorTypes(t *testing.T) {
	for _, c := range []struct {
		file, name string
		flags      vendorSources
	}{
		{"vendor_syntax.go", "vendorConstruct", vendorSQLServer | vendorOracle},
		{"engine_syntax.go", "checkWarehouseSyntax", vendorWarehouse},
	} {
		want := typeSwitches(t, c.file, c.name)
		got := map[string]bool{}
		for typ, flags := range vendorTypes {
			if flags&c.flags != 0 {
				got[typ.Name()] = true
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: vendorTypes has %v, the switch has %v", c.name, got, want)
		}
	}
}

// TestVendorWordFirstLetters checks that vendorBytes marks the first letter of
// every word of vendorWord, in both letter cases.
func TestVendorWordFirstLetters(t *testing.T) {
	src, err := os.ReadFile("vendor_syntax.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := strings.Cut(string(src), "func vendorWord(")
	body, _, _ = strings.Cut(body, "\n}\n")
	words := 0
	parts := strings.Split(body, "\"")
	for i := 1; i < len(parts); i += 2 {
		word := parts[i]
		for _, from := range []keywords.SQLDialect{dBigQuery, dClickHouse, dSnowflake, dMySQL, dPostgres, dOracle, dSQLServer, dSQLite, dRedshift, keywords.DialectDuckDB} {
			if !vendorWord(word, from) {
				continue
			}
			words++
			for _, c := range []byte{word[0], strings.ToUpper(word)[0]} {
				if vendorBytes[c]&vendorSourceBits(from) == 0 {
					t.Errorf("%s: %q is skipped: no flag for %q", from, word, c)
				}
			}
		}
	}
	if words < 150 {
		t.Errorf("only %d words found", words)
	}
}
