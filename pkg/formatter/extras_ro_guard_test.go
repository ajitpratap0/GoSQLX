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
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// TestReadOnlyExtrasZeroValuesStayZero guards selectExtras, insertExtras and
// dmlExtras: statements without dialect metadata share one zero value per
// type, so a renderer writing through the view would change the output of
// every later statement (and race). It renders the real-world corpus of
// every dialect in both styles, then checks the shared values are still zero.
func TestReadOnlyExtrasZeroValuesStayZero(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "realworld", "*", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no corpus files (err %v)", err)
	}
	rendered := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		d := keywords.SQLDialect(filepath.Base(filepath.Dir(f)))
		tree, err := parser.ParseWithDialect(string(src), d)
		if err != nil {
			continue // known failures are listed in known_failures.txt
		}
		for _, opts := range []ast.FormatOptions{ast.CompactStyle(), ast.ReadableStyle()} {
			opts.Dialect = string(d)
			_, _ = FormatASTChecked(tree, opts)
			_ = FormatAST(tree, opts)
		}
		ast.ReleaseAST(tree)
		rendered++
	}
	if rendered == 0 {
		t.Fatal("no corpus file parsed")
	}
	for name, ok := range map[string]bool{
		"zeroSelectExtras": reflect.DeepEqual(zeroSelectExtras, ast.SelectExtras{}),
		"zeroInsertExtras": reflect.DeepEqual(zeroInsertExtras, ast.InsertDialectFields{}),
		"zeroDMLExtras":    reflect.DeepEqual(zeroDMLExtras, ast.DMLTargetFields{}),
	} {
		if !ok {
			t.Errorf("%s was written through a read-only view", name)
		}
	}
}
