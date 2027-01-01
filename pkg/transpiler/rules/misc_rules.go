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

// ValuesRowsPlain writes MySQL's VALUES ROW(1, 2), ROW(3, 4) rows, of a
// VALUES query and of INSERT ... VALUES, as (1, 2), (3, 4): the spelling of
// every other engine, MariaDB included, which rejects ROW(...) there. The
// rows are the same (checked on MySQL 8.4 and MariaDB 11.8).
func ValuesRowsPlain(stmt ast.Statement) error {
	if stmt == nil {
		return nil
	}
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Values:
			if x != nil {
				x.RowConstructor = false
			}
		case *ast.InsertStatement:
			if x != nil && x.Extras != nil {
				x.Extras.ValuesRow = false
			}
		case *ast.MySQLReplaceStatement:
			if x != nil {
				x.ValuesRow = false
			}
		}
		return true
	})
	return nil
}

// valuesFunctionStep refuses the function VALUES(...) for MySQL and MariaDB
// targets when another dialect wrote it: there it names the new row in ON
// DUPLICATE KEY UPDATE, and elsewhere returns NULL. A MySQL or MariaDB source
// writes the function on purpose and is not affected. A VALUES list inside
// IN (...) is a query, not this function: MariaDB 11.8 runs it as written and
// MySQL 8.4 with ROW(...) rows (valuesStep), so it is kept.
func valuesFunctionStep(to keywords.SQLDialect) step {
	return step{
		pred: func(n ast.Node) bool {
			x, ok := n.(*ast.FunctionCall)
			return ok && x != nil && strings.EqualFold(x.Name, "VALUES")
		},
		apply: func(stmt ast.Statement) error {
			var err error
			ast.Inspect(stmt, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.UpsertClause:
					return false // translated from EXCLUDED.column
				case *ast.FunctionCall:
					if strings.EqualFold(x.Name, "VALUES") {
						err = fmt.Errorf("the function VALUES(...) cannot be transpiled to %s: it names the new row of ON DUPLICATE KEY UPDATE there", to)
					}
				}
				return err == nil
			})
			return err
		},
	}
}
