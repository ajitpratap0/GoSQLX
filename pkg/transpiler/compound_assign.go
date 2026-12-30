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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// expandCompoundAssignments rewrites SQL Server's SET a += b as
// a = a + (b) for a target without compound operators. It runs before every
// check and rule, so the operator is then translated or refused like the
// expression written out (string concatenation, ^ as XOR, % on Oracle).
func expandCompoundAssignments(statements []ast.Statement, to keywords.SQLDialect) error {
	var refused error
	for _, stmt := range statements {
		ast.Inspect(stmt, func(n ast.Node) bool {
			switch s := n.(type) {
			case *ast.UpdateStatement:
				for i := range s.Assignments {
					a := &s.Assignments[i]
					if column, ok := a.Column.(*ast.Identifier); ok && a.Compound != 0 {
						a.Value = compoundValue(*column, a.Compound, a.Value)
						a.Compound = 0
					}
				}
			case *ast.MergeStatement:
				for _, when := range s.WhenClauses {
					if when == nil || when.Action == nil {
						continue
					}
					for i := range when.Action.SetClauses {
						c := &when.Action.SetClauses[i]
						if c.Compound == 0 {
							continue
						}
						column, ok := c.ColumnIdentifier()
						if !ok {
							refused = &UnsupportedConstructError{
								Construct: "compound assignment to a column name with a dot",
								Target:    to,
								Hint:      "write the assignment out as column = column + value",
							}
							return false
						}
						c.Value = compoundValue(*column, c.Compound, c.Value)
						c.Compound = 0
					}
				}
			}
			return true
		})
	}
	return refused
}

// compoundValue builds column op (value). The parentheses keep T-SQL's
// reading of a -= b + c as a - (b + c).
func compoundValue(column ast.Identifier, op byte, value ast.Expression) ast.Expression {
	return &ast.BinaryExpression{
		Left:     &column,
		Operator: string(op),
		Right:    &ast.ParenthesizedExpression{Expr: value, Pos: column.Pos},
		// ^ is exclusive OR in T-SQL.
		BitwiseXor:    op == '^',
		XorAtAdditive: op == '^',
		Pos:           column.Pos,
	}
}
