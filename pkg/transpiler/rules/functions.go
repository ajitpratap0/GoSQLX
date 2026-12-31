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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// plainCall returns the function call when it is an ordinary call (no window,
// filter, DISTINCT, ordering or parametric arguments) of the given name and
// argument count.
func plainCall(e ast.Expression, argc int, names ...string) *ast.FunctionCall {
	f, ok := e.(*ast.FunctionCall)
	if !ok || f == nil || len(f.Arguments) != argc || f.Over != nil || f.Filter != nil ||
		f.Distinct || len(f.OrderBy) > 0 || len(f.WithinGroup) > 0 || len(f.Parameters) > 0 || f.NullTreatment != "" {
		return nil
	}
	for _, n := range names {
		if strings.EqualFold(f.Name, n) {
			return f
		}
	}
	return nil
}

// portableFunctionNames are the vendor functions PortableFunctions may
// rewrite; the pre-check skips the reflective walk for every other call.
var portableFunctionNames = map[string]struct{}{
	"IFF": {}, "IIF": {}, "ISNULL": {}, "IFNULL": {}, "NVL": {},
	"ZEROIFNULL": {}, "NULLIFZERO": {}, "NOW": {},
}

func isPortableFunction(n ast.Node) bool {
	f, ok := n.(*ast.FunctionCall)
	if !ok || f == nil || len(f.Name) > len("NULLIFZERO") {
		return false
	}
	_, ok = portableFunctionNames[strings.ToUpper(f.Name)]
	return ok
}

func coalesceOf(args ...ast.Expression) ast.Expression {
	return &ast.FunctionCall{Name: "COALESCE", Arguments: args}
}

// nativeFunctions lists the targets that spell a function natively, so a
// rewrite is skipped for them.
func nativeFunction(to keywords.SQLDialect, name string) bool {
	switch name {
	case "IIF":
		return to == keywords.DialectSQLServer
	case "IFF", "ZEROIFNULL", "NULLIFZERO":
		return to == keywords.DialectSnowflake
	case "ISNULL":
		return to == keywords.DialectSQLServer
	case "IFNULL":
		// BigQuery also has a two-argument IFNULL.
		// https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/conditional_expressions#ifnull
		switch to {
		case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectSQLite,
			keywords.DialectSnowflake, keywords.DialectClickHouse, keywords.DialectBigQuery:
			return true
		}
	case "NVL":
		return to == keywords.DialectOracle || to == keywords.DialectSnowflake
	}
	return false
}

// PortableFunctions returns a rule that replaces vendor functions that have an
// exact standard spelling with it, for targets that lack the vendor name. The
// rewrite does not depend on the source dialect.
//
//	IFF(c, a, b), IIF(c, a, b)   CASE WHEN c THEN a ELSE b END
//	ISNULL(a, b), IFNULL(a, b),
//	NVL(a, b)                    COALESCE(a, b)
//	ZEROIFNULL(x)                COALESCE(x, 0)
//	NULLIFZERO(x)                NULLIF(x, 0)
//	NOW()                        the target's current-timestamp spelling
//
// SQL Server GETDATE() and Oracle SYSDATE are not handled here: the
// fail-closed current-time hazard owns them (CURRENT_TIMESTAMP, or an error
// under date arithmetic), and GETDATE from any other source is a user function.
//
// Only the argument counts above are rewritten (MySQL's one-argument ISNULL
// tests for NULL and is not a COALESCE). Functions with no exact equivalent
// are left untouched.
func PortableFunctions(to keywords.SQLDialect) func(ast.Statement) error {
	return portableStep("", to).rule
}

func portableStep(from, to keywords.SQLDialect) step {
	return exprStep(isPortableFunction, func(e ast.Expression) (ast.Expression, error) {
		if f, ok := e.(*ast.FunctionCall); ok && (f.NameQuote != 0 ||
			strings.EqualFold(f.Name, "IFNULL") && from != "" && !nativeFunction(from, "IFNULL")) {
			return e, nil
		}
		if f := plainCall(e, 3, "IFF", "IIF"); f != nil && !nativeFunction(to, strings.ToUpper(f.Name)) {
			return &ast.CaseExpression{
				WhenClauses: []ast.WhenClause{{Condition: f.Arguments[0], Result: f.Arguments[1]}},
				ElseClause:  f.Arguments[2],
			}, nil
		}
		if f := plainCall(e, 2, "ISNULL", "IFNULL", "NVL"); f != nil && !nativeFunction(to, strings.ToUpper(f.Name)) {
			return coalesceOf(f.Arguments...), nil
		}
		if f := plainCall(e, 1, "ZEROIFNULL"); f != nil && !nativeFunction(to, "ZEROIFNULL") {
			return coalesceOf(f.Arguments[0], intLit(0)), nil
		}
		if f := plainCall(e, 1, "NULLIFZERO"); f != nil && !nativeFunction(to, "NULLIFZERO") {
			return &ast.FunctionCall{Name: "NULLIF", Arguments: []ast.Expression{f.Arguments[0], intLit(0)}}, nil
		}
		if f := plainCall(e, 0, "NOW"); f != nil && f.NameQuote == 0 {
			return currentTimestamp(f, to), nil
		}
		return e, nil
	})
}

// currentTimestamp spells the zero-argument "now" function for the target.
func currentTimestamp(f *ast.FunctionCall, to keywords.SQLDialect) ast.Expression {
	var want string
	switch to {
	case keywords.DialectSQLServer:
		want = "GETDATE"
	case keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB:
		want = "NOW"
	case keywords.DialectSQLite, keywords.DialectOracle:
		return identNamed("CURRENT_TIMESTAMP")
	default:
		return f
	}
	if strings.EqualFold(f.Name, want) {
		return f
	}
	return &ast.FunctionCall{Name: want}
}
