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
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// lagLeadDefaultTarget reports whether the target's LAG and LEAD take no
// default value (a third argument): LAG(expr [, offset]) OVER (...).
//
//   - MariaDB: checked on MariaDB 11.8, where LAG(a, 1, 0) and
//     LEAD(a, 1, NULL) are ER 1064 (syntax error) and LAG(a, 1) runs.
//   - Redshift: its reference gives LAG (value_expr [, offset]) and
//     LEAD (value_expr [, offset]); there is no local engine to run.
//
// The other targets accept the default: PostgreSQL, MySQL 8.4, SQL Server,
// Oracle, SQLite, Snowflake, BigQuery and ClickHouse 26.11 (lag(v, 1, 0)).
func lagLeadDefaultTarget(to keywords.SQLDialect) bool {
	return to == keywords.DialectMariaDB || to == keywords.DialectRedshift
}

// lagLeadDefaultStep writes LAG and LEAD window calls with a default value
// for a target whose LAG and LEAD take none (lagLeadDefaultTarget).
//
// A NULL default is the value the call returns past the edge of the
// partition anyway, so it is dropped:
//
//	PostgreSQL: SELECT LEAD(v, 2, NULL) OVER (ORDER BY id) FROM t
//	MariaDB:    SELECT LEAD(v, 2) OVER (ORDER BY id) FROM t
//
// Any other default, CAST(NULL AS INT) included, is refused. COALESCE(LAG(v, 1), d) is not the same call:
// it also replaces a NULL that the row it reads holds, where LAG(v, 1, d)
// returns that NULL.
func lagLeadDefaultStep(to keywords.SQLDialect) step {
	return exprStep(isLagLeadWithDefault, func(e ast.Expression) (ast.Expression, error) {
		if !isLagLeadWithDefault(e) {
			return e, nil
		}
		f := e.(*ast.FunctionCall)
		if lit, ok := f.Arguments[2].(*ast.LiteralValue); ok && lit != nil && strings.EqualFold(lit.Type, "null") {
			f.Arguments = f.Arguments[:2:2]
			return f, nil
		}
		name := strings.ToUpper(f.Name)
		return nil, fmt.Errorf("%s() with a default value (third argument) cannot be transpiled to %s, whose %s takes only (expr [, offset]); COALESCE(%s(v, n), default) also replaces a NULL the row read holds, so rewrite the query by hand, or drop the default if NULL past the window edge is acceptable", name, to, name, name)
	})
}

// isLagLeadWithDefault reports whether n is a LAG or LEAD window call with
// three arguments (expr, offset, default). A delimited name ("LAG"(...)) is
// left alone: it may name a user-defined function, which is copied as on
// main.
func isLagLeadWithDefault(n ast.Node) bool {
	f, ok := n.(*ast.FunctionCall)
	if !ok || f == nil || f.Over == nil || len(f.Arguments) != 3 || f.NameQuote != 0 {
		return false
	}
	return strings.EqualFold(f.Name, "LAG") || strings.EqualFold(f.Name, "LEAD")
}
