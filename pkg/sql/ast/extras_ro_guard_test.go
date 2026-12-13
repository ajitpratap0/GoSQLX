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

package ast_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestReadOnlyExtrasZeroValuesStayZero guards the read-only extras views
// (extras_ro.go): nodes without dialect metadata share one zero value per
// metadata type, so a write through a view would silently change every such
// node (and race). It runs SQL(), the visitor and the formatter over the
// real-world corpus of every dialect, then checks that each shared zero value
// still equals its type's zero value.
func TestReadOnlyExtrasZeroValuesStayZero(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "testdata", "realworld", "*", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no corpus files (err %v)", err)
	}
	parsed := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		d := keywords.SQLDialect(filepath.Base(filepath.Dir(f)))
		tree, err := gosqlx.ParseWithDialect(string(src), d)
		if err != nil {
			continue // known failures are listed in known_failures.txt
		}
		parsed++
		for _, s := range tree.Statements {
			if w, ok := s.(interface{ SQL() string }); ok {
				_ = w.SQL()
			}
			ast.Inspect(s, func(ast.Node) bool { return true })
		}
		ast.ReleaseAST(tree)
		for _, opts := range []gosqlx.FormatOptions{gosqlx.DefaultFormatOptions(), {IndentSize: 4, UppercaseKeywords: true, AddSemicolon: true}} {
			_, _ = gosqlx.FormatWithDialect(string(src), opts, d)
		}
	}
	if parsed == 0 {
		t.Fatal("no corpus file parsed")
	}
	if bad := ast.MutatedZeroExtras(); len(bad) > 0 {
		t.Fatalf("shared zero extras written through a read-only view: %v", bad)
	}
}
