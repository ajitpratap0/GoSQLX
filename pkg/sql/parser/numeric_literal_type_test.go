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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestNumericLiteralType(t *testing.T) {
	tests := []struct {
		value, want string
	}{
		{"1", "int"},
		{"1.5", "float"},
		{"5.", "float"},
		{"1e3", "float"},
		{"1E-3", "float"},
		{"0x1F", "int"},
		{"0x1E", "int"},
		{"0X1e", "int"},
		{"0xE", "int"},
		{"0", "int"},
	}
	for _, tt := range tests {
		if got := numericLiteralType(tt.value); got != tt.want {
			t.Errorf("numericLiteralType(%q) = %q, want %q", tt.value, got, tt.want)
		}
	}
}

// TestHexLiteralTypedInt checks that a hex literal whose digits include E is
// typed int: the E is a hex digit, not an exponent.
func TestHexLiteralTypedInt(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectClickHouse, keywords.DialectSQLite} {
		for _, sql := range []string{"SELECT 0x1E", "SELECT 0x1F", "SELECT 0xE5"} {
			t.Run(string(d)+"/"+sql, func(t *testing.T) {
				tree, err := ParseWithDialect(sql, d)
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				defer ast.ReleaseAST(tree)
				sel, ok := tree.Statements[0].(*ast.SelectStatement)
				if !ok {
					t.Fatalf("got %T, want *ast.SelectStatement", tree.Statements[0])
				}
				lit, ok := sel.Columns[0].(*ast.LiteralValue)
				if !ok {
					t.Fatalf("got %T, want *ast.LiteralValue", sel.Columns[0])
				}
				if lit.Type != "int" {
					t.Errorf("type = %q, want int", lit.Type)
				}
			})
		}
	}
}

func TestNumericLiteralSpellingAndOwnership(t *testing.T) {
	want := []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "01", "10", "1.0", "1e3"}
	for _, d := range []keywords.SQLDialect{keywords.DialectSQLServer, keywords.DialectPostgreSQL} {
		tree, err := ParseWithDialect("SELECT "+strings.Join(want, ", "), d)
		if err != nil {
			t.Fatal(err)
		}
		defer ast.ReleaseAST(tree)
		sel, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok {
			t.Fatalf("%s: expected SELECT, got %T", d, tree.Statements[0])
		}
		cols := sel.Columns
		if len(cols) != len(want) {
			t.Fatalf("%s: got %d columns, want %d", d, len(cols), len(want))
		}
		for i, s := range want {
			lit, ok := cols[i].(*ast.LiteralValue)
			if !ok || lit == nil || lit.Value != s || lit.Type != numericLiteralType(s) || lit.SQL() != s {
				t.Fatalf("%s: column %d = %#v, want numeric literal %q", d, i, cols[i], s)
			}
			if i == 0 {
				// The second zero must remain unchanged.
				lit.Value = "changed"
			}
		}
	}
}

func TestNumericLiteralSingleDigitAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts require a non-race build")
	}
	p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
	defer p.Release()
	p.tokens = preprocessTokens(sqlServerTokens(t, "7"))
	var expr ast.Expression
	var err error
	n := testing.AllocsPerRun(100, func() {
		p.seek(0)
		expr, err = p.parsePrimaryExpression()
	})
	if lit, ok := expr.(*ast.LiteralValue); err != nil || !ok || lit == nil || lit.Value != "7" {
		t.Fatalf("unexpected literal %#v, error %v", expr, err)
	}
	if n > 1 {
		t.Fatalf("single digit allocated %g times, want only the literal node", n)
	}
}
