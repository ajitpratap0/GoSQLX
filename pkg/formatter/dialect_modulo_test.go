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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// Modulo spellings are translated by the transpiler, which knows the source
// dialect (#1051). The dialect pass of the formatter renders the tree it is
// given: MOD(a, b) and a % b stay as written whether or not another construct
// of the statement (here PostgreSQL ^) starts the pass.
func TestDialectRenderKeepsModulo(t *testing.T) {
	for _, c := range []struct{ dialect, in, want string }{
		{"oracle", "SELECT MOD(a, b), a % b, a ^ 2 FROM t", "SELECT MOD(a, b), a % b, POWER(a, 2) FROM t"},
		{"oracle", "SELECT MOD(a, b), a % b FROM t", "SELECT MOD(a, b), a % b FROM t"},
		{"sqlserver", "SELECT MOD(a, b), a ^ 2 FROM t", "SELECT MOD(a, b), POWER(a, 2) FROM t"},
		{"bigquery", "SELECT a % b, a ^ 2 FROM t", "SELECT a % b, POWER(a, 2) FROM t"},
	} {
		tree, err := parser.ParseWithDialect(c.in, "postgresql")
		if err != nil {
			t.Fatalf("parse %q: %v", c.in, err)
		}
		style := ast.CompactStyle()
		style.Dialect = c.dialect
		out, err := FormatASTChecked(tree, style)
		ast.ReleaseAST(tree)
		if err != nil || out != c.want {
			t.Errorf("%s: %q = %q, %v; want %q", c.dialect, c.in, out, err, c.want)
		}
	}
}
