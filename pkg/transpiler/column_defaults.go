// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// parenthesizeDefaults puts a DEFAULT value in parentheses where the target
// reads only simpler forms without them. A column may have been written that
// way in the source, or a rule may have replaced a call by an operator.
func parenthesizeDefaults(stmt ast.Statement, to keywords.SQLDialect) {
	var bare func(ast.Expression) bool
	switch to {
	case dPostgres, dRedshift:
		bare = postgresBareDefault
	case dMySQL, dMariaDB:
		bare = mysqlBareDefault
	case dSQLite:
		// https://www.sqlite.org/syntax/column-constraint.html
		bare = func(e ast.Expression) bool {
			u, ok := e.(*ast.UnaryExpression)
			return !ok || u.Operator != ast.Not
		}
	default:
		return
	}
	column := func(c *ast.ColumnDef) {
		for i := range c.Constraints {
			if k := &c.Constraints[i]; k.Default != nil && (!bare(k.Default) || to == dMySQL && expressionDefault(c.Type, k.Default)) {
				k.Default = paren(k.Default)
			}
		}
	}
	switch s := stmt.(type) {
	case *ast.CreateTableStatement:
		for i := range s.Columns {
			column(&s.Columns[i])
		}
	case *ast.AlterStatement:
		ops := s.Operations
		if len(ops) == 0 && s.Operation != nil {
			ops = []ast.AlterOperation{s.Operation}
		}
		for _, o := range ops {
			op, ok := o.(*ast.AlterTableOperation)
			if !ok || op == nil {
				continue
			}
			if op.ColumnDef != nil {
				column(op.ColumnDef)
			}
			for _, c := range op.ColumnDefs {
				column(c)
			}
			// PostgreSQL reads any expression after SET DEFAULT.
			if op.DefaultValue != nil && mysqlFamily(to) && !bare(op.DefaultValue) {
				op.DefaultValue = paren(op.DefaultValue)
			}
		}
	}
}

// postgresBareDefault reports a value of the b_expr grammar, which has
// arithmetic but no AT TIME ZONE, AND, OR, NOT, IN, LIKE, BETWEEN or IS NULL.
// https://www.postgresql.org/docs/17/sql-createtable.html
func postgresBareDefault(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.AtTimeZoneExpression, *ast.BetweenExpression, *ast.InExpression:
		return false
	case *ast.UnaryExpression:
		return x.Operator != ast.Not && postgresBareDefault(x.Expr)
	case *ast.BinaryExpression:
		switch x.Operator {
		case "+", "-", "*", "/", "%", "^", "||", "=", "<", ">", "<=", ">=", "<>", "!=":
			return !x.Not && postgresBareDefault(x.Left) && postgresBareDefault(x.Right)
		}
		return false
	}
	return true
}

// mysqlBareDefault reports a literal or the current timestamp. Everything
// else is an expression default, which MySQL reads only in parentheses.
// https://dev.mysql.com/doc/refman/8.4/en/data-type-defaults.html
func mysqlBareDefault(e ast.Expression) bool {
	name := ""
	switch x := e.(type) {
	case *ast.LiteralValue, *ast.ParenthesizedExpression:
		return true
	case *ast.UnaryExpression:
		_, literal := x.Expr.(*ast.LiteralValue)
		return literal && (x.Operator == ast.Minus || x.Operator == ast.Plus)
	case *ast.Identifier:
		name = x.Name
	case *ast.FunctionCall:
		name = x.Name
	}
	switch strings.ToUpper(name) {
	case "CURRENT_TIMESTAMP", "NOW", "LOCALTIME", "LOCALTIMESTAMP", "TRUE", "FALSE", "NULL":
		return true
	}
	return false
}

// expressionDefault reports a value of a TEXT, BLOB or JSON column, which
// MySQL reads as an expression default only (error 1101). NULL is allowed.
// https://dev.mysql.com/doc/refman/8.4/en/data-type-defaults.html
func expressionDefault(typ string, e ast.Expression) bool {
	switch word, _ := typeName(strings.ToUpper(typ)); word {
	case "TEXT", "TINYTEXT", "MEDIUMTEXT", "LONGTEXT", "BLOB", "TINYBLOB", "MEDIUMBLOB", "LONGBLOB", "JSON":
	default:
		return false
	}
	switch x := e.(type) {
	case *ast.ParenthesizedExpression:
		return false
	case *ast.LiteralValue:
		return x.Type != "null"
	case *ast.Identifier:
		return !strings.EqualFold(x.Name, "NULL")
	}
	return true
}
