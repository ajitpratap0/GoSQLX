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

// nonTextConcatOperand reports whether e is syntactically an array or JSON
// value, for which || appends or merges instead of concatenating text
// (PostgreSQL ARRAY[1] || ARRAY[2], jsonb || jsonb). Neither SQL Server's +
// nor MySQL's CONCAT() can express that, so the || rewrites refuse it. A bare
// column of such a type cannot be recognised without a schema and is not
// checked.
func nonTextConcatOperand(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.ParenthesizedExpression:
		return x != nil && nonTextConcatOperand(x.Expr)
	case *ast.ArrayConstructorExpression:
		return x != nil
	case *ast.CastExpression:
		if x == nil {
			return false
		}
		t := strings.ToLower(x.Type)
		return strings.Contains(t, "json") || strings.Contains(t, "[]") || strings.HasPrefix(t, "array")
	}
	return false
}

// checkConcatOperands returns a rewriter that fails on a || with an array or
// JSON operand and otherwise leaves every expression alone.
func checkConcatOperands(to keywords.SQLDialect) exprRewriter {
	return func(e ast.Expression) (ast.Expression, error) {
		if bin, ok := isConcat(e); ok && (nonTextConcatOperand(bin.Left) || nonTextConcatOperand(bin.Right)) {
			return nil, fmt.Errorf("|| on an array or JSON value cannot be transpiled to %s", to)
		}
		return e, nil
	}
}

// ConcatToSQLServerPlus rewrites the || concatenation operator to SQL Server's
// + operator. The transpiler applies it whenever the source dialect reads ||
// as concatenation (PostgreSQL, SQLite, Oracle, Snowflake, ClickHouse, ...).
//
// SQL Server's + adds numbers and rejects mixed types, so every operand that
// is not a string literal (or an earlier || of this chain) is wrapped in
// CAST(... AS NVARCHAR(MAX)). That keeps || semantics: text conversion of any
// operand type, and NULL in any operand gives NULL (SQL Server's default
// CONCAT_NULL_YIELDS_NULL ON; CONCAT() would instead treat NULL as ”).
// An operand that is itself an addition or subtraction is parenthesised by the
// cast.
//
// PostgreSQL: SELECT first || ' ' || last FROM t
// SQL Server: SELECT CAST(first AS NVARCHAR(MAX)) + ' ' + CAST(last AS NVARCHAR(MAX)) FROM t
func ConcatToSQLServerPlus(stmt ast.Statement) error {
	if stmt == nil || !containsConcat(stmt) {
		return nil
	}
	if err := rewriteExprs(stmt, checkConcatOperands(keywords.DialectSQLServer)); err != nil {
		return err
	}
	built := make(map[*ast.BinaryExpression]struct{})
	isString := func(e ast.Expression) bool {
		switch x := e.(type) {
		case *ast.LiteralValue:
			return x != nil && x.Type == "string"
		case *ast.BinaryExpression:
			_, ok := built[x]
			return ok
		}
		return false
	}
	operand := func(e ast.Expression) ast.Expression {
		if isString(e) {
			return e
		}
		return &ast.CastExpression{Expr: e, Type: "NVARCHAR(MAX)"}
	}
	return rewriteExprs(stmt, func(e ast.Expression) (ast.Expression, error) {
		bin, ok := isConcat(e)
		if !ok {
			return e, nil
		}
		sum := &ast.BinaryExpression{Left: operand(bin.Left), Operator: "+", Right: operand(bin.Right)}
		built[sum] = struct{}{}
		return sum, nil
	})
}
