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

package rules

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// ILikeToLower rewrites ILIKE to the LOWER(a) LIKE LOWER(b) pair for targets
// that have no ILIKE (MySQL, MariaDB, SQL Server, Oracle, SQLite). The
// transpiler applies it for every source dialect, so a ClickHouse, Snowflake or
// PostgreSQL ILIKE is rewritten the same way. NOT ILIKE keeps its negation.
//
// ClickHouse: url ILIKE '%p%'
// MySQL:      LOWER(url) LIKE LOWER('%p%')
//
// LOWER on both sides matches ILIKE for ASCII and for any collation LOWER
// folds; MySQL's default case-insensitive collations already ignore case.
func ILikeToLower(stmt ast.Statement) error { return iLikeStep.rule(stmt) }

var iLikeStep = exprStep(isILike, func(e ast.Expression) (ast.Expression, error) {
	bin, ok := e.(*ast.BinaryExpression)
	if !ok || bin == nil || !strings.EqualFold(bin.Operator, "ILIKE") {
		return e, nil
	}
	bin.Operator = "LIKE"
	bin.Left = &ast.FunctionCall{Name: "LOWER", Arguments: []ast.Expression{bin.Left}}
	bin.Right = &ast.FunctionCall{Name: "LOWER", Arguments: []ast.Expression{bin.Right}}
	return bin, nil
})

func isILike(n ast.Node) bool {
	bin, ok := n.(*ast.BinaryExpression)
	return ok && bin != nil && strings.EqualFold(bin.Operator, "ILIKE")
}
