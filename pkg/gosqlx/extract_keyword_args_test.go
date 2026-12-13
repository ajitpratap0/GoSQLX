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

package gosqlx

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// TestKeywordArgFuncOf checks that the first-letter and length pre-filter in
// keywordArgFuncOf lets every date and convert function through, in any case,
// and keeps ordinary functions out. A new member of datePartFunctions with
// another first letter or a shorter name fails here until the filter allows it.
func TestKeywordArgFuncOf(t *testing.T) {
	arg := []ast.Expression{&ast.Identifier{Name: "x"}}
	for name := range datePartFunctions {
		for _, spelled := range []string{name, strings.ToLower(name)} {
			if got := keywordArgFuncOf(&ast.FunctionCall{Name: spelled, Arguments: arg}); got != datePartArgs {
				t.Errorf("%s: got %d, want datePartArgs", spelled, got)
			}
		}
	}
	for _, name := range []string{"CONVERT", "convert", "TRY_CONVERT", "Try_Convert"} {
		if got := keywordArgFuncOf(&ast.FunctionCall{Name: name, Arguments: arg}); got != convertTypeArg {
			t.Errorf("%s: got %d, want convertTypeArg", name, got)
		}
	}
	for _, name := range []string{"", "COUNT", "UPPER", "DATE", "TIME", "TIMESTAMP", "LOWER", "COALESCE", "CONVERT_TZ", "TRIM"} {
		if got := keywordArgFuncOf(&ast.FunctionCall{Name: name, Arguments: arg}); got != noKeywordArgs {
			t.Errorf("%s: got %d, want noKeywordArgs", name, got)
		}
	}
}

// TestKeywordArgumentsOnlyForColumns checks the keyword-argument check is
// skipped when the walk collects no columns: a bare identifier contributes
// nothing else, so ExtractFunctions and ExtractTables need not classify calls.
func TestKeywordArgumentsOnlyForColumns(t *testing.T) {
	fc := &ast.FunctionCall{Name: "DATEADD", Arguments: []ast.Expression{&ast.Identifier{Name: "day"}}}
	for _, want := range []extractKind{extractTables, extractTablesQualified, extractFunctions} {
		if got := keywordArgFuncFor(fc, want); got != noKeywordArgs {
			t.Errorf("want %b: got %d, want noKeywordArgs", want, got)
		}
	}
	for _, want := range []extractKind{extractColumns, extractColumnsQualified, extractAll} {
		if got := keywordArgFuncFor(fc, want); got != datePartArgs {
			t.Errorf("want %b: got %d, want datePartArgs", want, got)
		}
	}
}

// TestSmallSetSpill checks a smallSet keeps every distinct member across the
// spill from its inline array into a map.
func TestSmallSetSpill(t *testing.T) {
	var s smallSet[string]
	for round := 0; round < 2; round++ {
		for i := 0; i < 3*smallSetInline; i++ {
			s.add(strings.Repeat("x", i+1))
		}
	}
	if got := s.len(); got != 3*smallSetInline {
		t.Fatalf("len = %d, want %d", got, 3*smallSetInline)
	}
	got := stringSetToSlice(&s)
	for i, v := range got {
		if len(v) != i+1 {
			t.Fatalf("member %d = %q, want %d x's", i, v, i+1)
		}
	}
}
