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

package transpiler_test

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// meaning parses sql in dialect d and lists every field of the tree that says
// what the statement means, one "Type.Field=value" line each and in tree
// order: which names, literals, operators and clauses there are and where.
// Only the spelling is left out: source positions, which delimiter a name had
// and whether an optional AS or a CAST in its x::type form was written. A name is listed as its parts, so
// one name with a dot in it differs from a path of two names, and a string
// differs from a name with the same text.
func meaning(t *testing.T, sql string, d keywords.SQLDialect) []string {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, d)
	if err != nil {
		t.Fatalf("%s parser rejects %q: %v", d, sql, err)
	}
	defer ast.ReleaseAST(tree)
	var out []string
	for i := range tree.Statements {
		out = appendMeaning(out, "", reflect.ValueOf(tree.Statements[i]))
	}
	return out
}

// spellingFields are the AST fields that record how a name was written.
var spellingFields = []string{"Quoted", "QuoteStyle", "AliasAS", "AliasBare", "DoubleColon"}

func appendMeaning(out []string, path string, v reflect.Value) []string {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return out
		}
		return appendMeaning(out, path, v.Elem())
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			out = appendMeaning(out, fmt.Sprintf("%s[%d]", path, i), v.Index(i))
		}
		return out
	case reflect.Struct:
		if parts, ok := nameParts(v); ok {
			out = append(out, fmt.Sprintf("%s:%s=%q", path, v.Type().Name(), parts))
		} else {
			out = append(out, path+":"+v.Type().Name())
		}
		for i := range v.NumField() {
			f := v.Type().Field(i)
			switch f.Type {
			case reflect.TypeFor[models.Location](), reflect.TypeFor[models.Span](),
				reflect.TypeFor[ast.NameQuote](), reflect.TypeFor[[]ast.NameQuote]():
				continue
			}
			if f.IsExported() && !slices.Contains(spellingFields, f.Name) {
				out = appendMeaning(out, path+"."+f.Name, v.Field(i))
			}
		}
		return out
	default:
		if v.IsZero() {
			return out
		}
		text := fmt.Sprint(v.Interface())
		if strings.HasSuffix(path, ".Type") {
			// A type name is kept as text, delimiters included.
			text = strings.ReplaceAll(text, "`", `"`)
		}
		return append(out, path+"="+text)
	}
}

// nameParts returns the separate names in the identifier or table path v.
func nameParts(v reflect.Value) ([]string, bool) {
	switch n := v.Interface().(type) {
	case ast.Identifier:
		name := n.Name
		if n.Table != "" {
			name = n.Table + "." + name
		}
		return splitName(name, n.Quotes, n.NameDots()), true
	case ast.TableReference:
		if n.Name == "" {
			return nil, false
		}
		return splitName(n.Name, n.NameQuote, n.NameDots()), true
	}
	return nil, false
}

func splitName(name string, q ast.NameQuote, d ast.NameDots) []string {
	parts, n := d.Parts(name, q)
	if n == 0 || n > len(parts) { // a longer path, of which Parts returns the end
		return strings.Split(name, ".")
	}
	return parts[:n]
}

// meaningDiff returns the first difference between two meanings, or "".
func meaningDiff(a, b []string) string {
	for i := range max(len(a), len(b)) {
		var x, y string
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return fmt.Sprintf("source has %q, output has %q", x, y)
		}
	}
	return ""
}

// TestMeaningDiff checks the comparison itself: it must see the changes that
// comparing quote or word counts misses.
func TestMeaningDiff(t *testing.T) {
	const pg, bq = keywords.DialectPostgreSQL, keywords.DialectBigQuery
	tests := []struct {
		name     string
		in, out  string
		sameWant bool
	}{
		{"delimiters only", `SELECT "a b" AS "C" FROM "d"."e f" x`, "SELECT `a b` `C` FROM d.`e f` AS x", true},
		{"name became a string", `SELECT "id" FROM t`, `SELECT "id" FROM t`, false},
		{"string became a name", `SELECT 'id' FROM t`, "SELECT `id` FROM t", false},
		{"column renamed", `SELECT "a b" FROM t`, "SELECT `a c` FROM t", false},
		{"letter case changed", `SELECT "Id" FROM t`, "SELECT `id` FROM t", false},
		{"one name became a path", `SELECT "a.b" FROM t`, "SELECT a.b FROM t", false},
		{"path became one name", `SELECT a.b FROM t`, "SELECT `a.b` FROM t", false},
		{"one table name became a path", `SELECT 1 FROM "a.b"`, "SELECT 1 FROM a.b", false},
		{"names swapped", `SELECT "a b", "c d" FROM t`, "SELECT `c d`, `a b` FROM t", false},
		{"comment swallowed the filter", `SELECT a FROM t WHERE b = 1`, "SELECT a FROM t # WHERE b = 1", false},
		{"string text changed", `SELECT 'a b' FROM t`, `SELECT 'a c' FROM t`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diff := meaningDiff(meaning(t, tt.in, pg), meaning(t, tt.out, bq))
			if (diff == "") != tt.sameWant {
				t.Errorf("same = %v, want %v: %s", diff == "", tt.sameWant, diff)
			}
		})
	}
}
