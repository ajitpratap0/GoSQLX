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

// ClickHouseOperators rewrites ClickHouse spellings that other dialects do not
// have: == (equality) becomes =, and the argument-less count() becomes
// COUNT(*).
//
// ClickHouse: SELECT count() FROM t WHERE a == 1
// PostgreSQL: SELECT COUNT(*) FROM t WHERE a = 1
func ClickHouseOperators(stmt ast.Statement) error { return clickHouseStep.rule(stmt) }

var clickHouseStep = exprStep(func(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.BinaryExpression:
		return x != nil && x.Operator == "=="
	case *ast.FunctionCall:
		return x != nil && len(x.Arguments) == 0
	}
	return false
}, func(e ast.Expression) (ast.Expression, error) {
	switch x := e.(type) {
	case *ast.BinaryExpression:
		if x.Operator == "==" {
			x.Operator = "="
		}
	case *ast.FunctionCall:
		if plainCall(x, 0, "count") != nil {
			x.Name = "COUNT"
			x.Arguments = []ast.Expression{identNamed("*")}
		}
	}
	return e, nil
})

// SQLiteInsertConflict rewrites SQLite's INSERT OR <resolution> for the
// target:
//
//	OR IGNORE   INSERT IGNORE (MySQL, MariaDB), ON CONFLICT DO NOTHING (PostgreSQL)
//	OR ABORT    the default behaviour of every target: the modifier is dropped
//
// OR REPLACE (which MySQL spells as the separate REPLACE INTO statement), OR
// FAIL, OR ROLLBACK, and OR IGNORE for any target not listed have no
// equivalent a rule can produce and return an error.
func SQLiteInsertConflict(to keywords.SQLDialect) func(ast.Statement) error {
	return func(stmt ast.Statement) error {
		ins, ok := stmt.(*ast.InsertStatement)
		if !ok || ins == nil || ins.Extras == nil {
			return nil
		}
		if to == keywords.DialectGeneric {
			// The generic dialect is not an engine: keep SQLite's spelling.
			return nil
		}
		var kept []string
		for _, m := range ins.Extras.Modifiers {
			switch strings.ToUpper(m) {
			case "OR ABORT":
			case "OR IGNORE":
				switch to {
				case keywords.DialectMySQL, keywords.DialectMariaDB:
					kept = append(kept, "IGNORE")
				case keywords.DialectPostgreSQL:
					if ins.OnConflict != nil {
						return fmt.Errorf("INSERT OR IGNORE with ON CONFLICT cannot be transpiled to %s", to)
					}
					ins.OnConflict = &ast.OnConflict{Action: ast.OnConflictAction{DoNothing: true}}
				default:
					return fmt.Errorf("INSERT OR IGNORE cannot be transpiled to %s", to)
				}
			case "OR REPLACE":
				// MySQL spells this REPLACE INTO, a separate statement kind that
				// a rule cannot swap in for the INSERT.
				return fmt.Errorf("INSERT OR REPLACE cannot be transpiled to %s", to)
			default:
				if strings.HasPrefix(strings.ToUpper(m), "OR ") {
					return fmt.Errorf("INSERT %s cannot be transpiled to %s", m, to)
				}
				kept = append(kept, m)
			}
		}
		ins.Extras.Modifiers = kept
		return nil
	}
}

// ValuesRowConstructor spells a VALUES query as MySQL 8 requires it, with ROW()
// around every row: VALUES ROW(1, 2), ROW(3, 4). A bare VALUES (1, 2) is
// accepted by PostgreSQL, SQL Server, SQLite and MariaDB but is a syntax error
// in MySQL. INSERT ... VALUES is a different construct and is not changed.
func ValuesRowConstructor(stmt ast.Statement) error { return valuesStep.rule(stmt) }

func isValues(n ast.Node) bool {
	v, ok := n.(*ast.Values)
	return ok && v != nil
}

var valuesStep = step{pred: isValues, apply: func(stmt ast.Statement) error {
	ast.Inspect(stmt, func(n ast.Node) bool {
		if v, ok := n.(*ast.Values); ok && v != nil {
			v.RowConstructor = true
		}
		return true
	})
	return nil
}}

// valuesFunctionStep refuses a VALUES list inside IN (...) for MySQL and
// MariaDB targets. A parser reading of it as a call of the function
// VALUES(...) would be read by MySQL and MariaDB as that function (it names
// the new row in ON DUPLICATE KEY UPDATE) returning NULL, not as a row list;
// a row-constructor query in an IN subquery is not checked against the
// engines, so it fails closed as well. A MySQL or MariaDB source writes the
// function on purpose and is not affected.
func valuesFunctionStep(to keywords.SQLDialect) step {
	return step{
		pred: func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FunctionCall:
				return x != nil && strings.EqualFold(x.Name, "VALUES")
			case *ast.InExpression:
				return x != nil && isValuesQuery(x.Subquery)
			}
			return false
		},
		apply: func(stmt ast.Statement) error {
			return fmt.Errorf("a VALUES list inside IN (...) cannot be transpiled to %s: use IN (SELECT ...) or a value list", to)
		},
	}
}

// isValuesQuery reports whether q is a VALUES query, alone or as the first
// operand of a set operation.
func isValuesQuery(q ast.Statement) bool {
	for {
		switch x := q.(type) {
		case *ast.Values:
			return x != nil
		case *ast.SetOperation:
			if x == nil {
				return false
			}
			q = x.Left
		default:
			return false
		}
	}
}
