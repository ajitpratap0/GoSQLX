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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// countAllNeeded reports whether COUNT(ALL x) must lose its quantifier for the
// pair. PostgreSQL and Redshift document ALL as the default, so COUNT(ALL x)
// is COUNT(x), as an aggregate and with OVER. BigQuery's documented call
// syntax has DISTINCT but no ALL, and its COUNT(x) counts the non-NULL values
// too. This follows the documentation, not an engine run; other sources have
// not been checked.
func countAllNeeded(from, to keywords.SQLDialect) bool {
	return to == keywords.DialectBigQuery &&
		(from == keywords.DialectPostgreSQL || from == keywords.DialectRedshift)
}

// dropCountAll rewrites COUNT(ALL x) as COUNT(x) in stmt. Calls the BigQuery
// documentation gives no COUNT(x) form for keep ALL, so the output check still
// refuses them: *, t.*, several arguments, ORDER BY inside the call, FILTER
// and any other clause. So does a quoted or qualified name, which may be
// another function.
func dropCountAll(stmt ast.Statement) {
	ast.Inspect(stmt, func(n ast.Node) bool {
		call, ok := n.(*ast.FunctionCall)
		if !ok || call == nil || call.Extras == nil || !call.Extras.All ||
			!strings.EqualFold(call.Name, "count") || call.NameQuote.HasParts() {
			return true
		}
		if len(call.Arguments) != 1 || len(call.OrderBy) != 0 || len(call.WithinGroup) != 0 ||
			call.Filter != nil || call.NullTreatment != "" {
			return true
		}
		if id, ok := call.Arguments[0].(*ast.Identifier); ok && id != nil && id.Name == "*" {
			return true
		}
		call.Extras.All = false
		return true
	})
}
