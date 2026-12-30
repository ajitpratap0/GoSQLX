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

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

// expandCompoundAssignments rewrites SQL Server's SET a += b as
// a = a + (b) for a target without compound operators. It runs before every
// check and rule, so the operator is then translated or refused like the
// expression written out (string concatenation, ^ as XOR, % on Oracle).
func expandCompoundAssignments(statements []ast.Statement) {
	for _, stmt := range statements {
		ast.Inspect(stmt, func(n ast.Node) bool {
			b, ok := n.(*ast.BinaryExpression)
			if ok && b.Extras != nil && b.Extras.CompoundAssignment {
				// The parentheses keep T-SQL's reading of a -= b + c as
				// a - (b + c).
				b.Right = &ast.ParenthesizedExpression{Expr: b.Right, Pos: b.Pos}
				b.Extras = nil
			}
			return true
		})
	}
}
