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

package security

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// The fast paths of the AST scan must answer exactly as the checks they
// short-circuit.

func TestFoldSetMatchesLookupFold(t *testing.T) {
	words := []string{"", "a", "A", "pwd", "PWD", "Password", "table_name", "CURRENT_USER",
		"current_userx", "@@version", "ſalt", "paſſword", "Paſſword", "ſysobjects", "\u212aey",
		"ᴋ", strings.Repeat("x", 70), "session_user", "Session_User", "hashed_password",
		"card_number", "admin_users", "all_objects", "ALL_OBJECTS", "v$session"}
	sets := []struct {
		name string
		m    map[string]bool
		f    *foldSet
	}{
		{"sensitiveColumns", sensitiveColumns, sensitiveColumnSet},
		{"metaNames", metaNames, metaNameSet},
		{"catalogWords", catalogWords, catalogWordSet},
	}
	for _, set := range sets {
		for k := range set.m {
			words = append(words, k, strings.ToUpper(k), k+"_", k[1:], k[:len(k)-1])
		}
	}
	for _, w := range words {
		for _, set := range sets {
			want, _ := lookupFold(set.m, w)
			if got := set.f.has(w); got != want {
				t.Errorf("%s.has(%q) = %v, want %v", set.name, w, got, want)
			}
		}
		if got, want := isMetaColumn(w), isMetaWord(w, false); got != want {
			t.Errorf("isMetaColumn(%q) = %v, want %v", w, got, want)
		}
	}
}

// fullConstTrue is astConstTrue without the operand-shape short cut.
func fullConstTrue(e ast.Expression) bool {
	n, ok := unwrapParens(e).(*ast.BinaryExpression)
	if !ok {
		v, _ := astConstTrue(e)
		return v
	}
	a, ok1 := astConst(n.Left)
	b, ok2 := astConst(n.Right)
	if !ok1 || !ok2 {
		return false
	}
	v, known := cmpConst(a, upperOp(n.Operator), b)
	return known && v
}

func TestOperandShapeShortCutKeepsFolding(t *testing.T) {
	operands := []ast.Expression{
		&ast.Identifier{Name: "a"},
		&ast.Identifier{Name: "A"},
		&ast.Identifier{Name: "a", Table: "t"},
		&ast.LiteralValue{Value: "1", Type: "INTEGER"},
		&ast.LiteralValue{Value: "1", Type: "int"},
		&ast.LiteralValue{Value: "a", Type: "STRING"},
		&ast.LiteralValue{Value: "1", Type: "string"},
		&ast.LiteralValue{Value: "true", Type: "BOOLEAN"},
		&ast.LiteralValue{Value: nil, Type: "NULL"},
		&ast.UnaryExpression{Operator: ast.Minus, Expr: &ast.LiteralValue{Value: "1", Type: "INTEGER"}},
		&ast.BinaryExpression{Left: &ast.LiteralValue{Value: "2", Type: "INTEGER"}, Operator: "-", Right: &ast.LiteralValue{Value: "1", Type: "INTEGER"}},
		&ast.ParenthesizedExpression{Expr: &ast.Identifier{Name: "a"}},
		&ast.FunctionCall{Name: "f"},
	}
	for _, op := range []string{"=", "==", "<=>", "<>", "!=", "<", ">", "<=", ">="} {
		for _, l := range operands {
			for _, r := range operands {
				e := &ast.BinaryExpression{Left: l, Operator: op, Right: r}
				got, _ := astConstTrue(e)
				if want := fullConstTrue(e); got != want {
					t.Errorf("astConstTrue(%T %s %T) = %v, want %v", l, op, r, got, want)
				}
			}
		}
	}
}

func TestIsSystemTableCatalogFilter(t *testing.T) {
	names := []string{"admin_users", "users", "V$SESSION", "v$", "x", "", "ſysobjects", "SYSOBJECTS",
		"Information_Schema", "information_schema.tables", "pg_x", "all_objects", "all_objectz", "dba_users"}
	for k := range catalogWords {
		names = append(names, k, strings.ToUpper(k), k+"x", k[:len(k)-1])
	}
	s := NewScanner()
	for _, n := range names {
		lower := strings.ToLower(n)
		want := slices.Contains(systemTableNames, lower) || catalogName(lower) != ""
		for _, p := range systemTablePrefixes {
			want = want || strings.HasPrefix(lower, p)
		}
		if got := s.isSystemTable(n); got != want {
			t.Errorf("isSystemTable(%q) = %v, want %v", n, got, want)
		}
	}
}
