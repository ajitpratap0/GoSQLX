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

// intDivStep returns the rewrite of the integer division operator DIV of
// MySQL, MariaDB and ClickHouse for a target without it. DIV truncates toward
// zero, also for decimal operands (7.5 DIV 2 = 3, -7 DIV 2 = -3):
//
//	PostgreSQL, BigQuery:        DIV(a, b)
//	SQL Server:                  a / b for whole-number operands, else CAST(a / b AS BIGINT)
//	Oracle, Snowflake, Redshift: TRUNC(a / b)
//	SQLite:                      CAST(a / b AS INTEGER)
//
// Division by zero still differs: MySQL returns NULL, the others raise an
// error (SQLite returns NULL).
func intDivStep(from, to keywords.SQLDialect) (step, bool) {
	if !hasDiv(from) || hasDiv(to) {
		return step{}, false
	}
	switch to {
	case keywords.DialectPostgreSQL, keywords.DialectBigQuery, keywords.DialectSQLServer,
		keywords.DialectOracle, keywords.DialectSnowflake, keywords.DialectRedshift, keywords.DialectSQLite:
	default:
		return step{}, false
	}
	return exprStep(isDiv, func(e ast.Expression) (ast.Expression, error) {
		b, ok := e.(*ast.BinaryExpression)
		if !ok || !isDiv(b) {
			return e, nil
		}
		quot := &ast.BinaryExpression{Left: b.Left, Operator: "/", Right: b.Right, Pos: b.Pos}
		switch to {
		case keywords.DialectPostgreSQL, keywords.DialectBigQuery:
			return &ast.FunctionCall{Name: "DIV", Arguments: []ast.Expression{b.Left, b.Right}, Pos: b.Pos}, nil
		case keywords.DialectSQLServer:
			if isIntegerTyped(b.Left) && isIntegerTyped(b.Right) {
				return quot, nil
			}
			return &ast.CastExpression{Expr: quot, Type: "BIGINT"}, nil
		case keywords.DialectSQLite:
			return &ast.CastExpression{Expr: quot, Type: "INTEGER"}, nil
		}
		return &ast.FunctionCall{Name: "TRUNC", Arguments: []ast.Expression{quot}, Pos: b.Pos}, nil
	}), true
}

// intSlashStep returns the rewrite of / between two whole-number operands
// from a dialect where it truncates (PostgreSQL, SQL Server, SQLite, Redshift:
// 7 / 2 is 3, -7 / 2 is -3) to one where it divides exactly (MySQL, MariaDB,
// Oracle, ClickHouse, Snowflake, BigQuery: 3.5):
//
//	MySQL, MariaDB, ClickHouse: a DIV b
//	Oracle, Snowflake:          TRUNC(a / b)
//	BigQuery:                   DIV(a, b)
//
// An operand of unknown type, such as a column, is left as written: the tree
// cannot tell an integer column from a decimal one.
func intSlashStep(from, to keywords.SQLDialect) (step, bool) {
	if !SlashTruncates(from) || !SlashExact(to) {
		return step{}, false
	}
	return exprStep(IsIntSlash, func(e ast.Expression) (ast.Expression, error) {
		b, ok := e.(*ast.BinaryExpression)
		if !ok || !IsIntSlash(b) {
			return e, nil
		}
		return TruncatedSlash(b, to), nil
	}), true
}

// TruncatedSlash writes a quotient that truncates toward zero in the target.
func TruncatedSlash(b *ast.BinaryExpression, to keywords.SQLDialect) ast.Expression {
	switch to {
	case keywords.DialectOracle, keywords.DialectSnowflake:
		return &ast.FunctionCall{Name: "TRUNC", Arguments: []ast.Expression{b}, Pos: b.Pos}
	case keywords.DialectBigQuery:
		return &ast.FunctionCall{Name: "DIV", Arguments: []ast.Expression{b.Left, b.Right}, Pos: b.Pos}
	}
	b.Operator = "DIV"
	return b
}

// SlashTruncates reports whether / of two integers truncates in d (7 / 2 is
// 3): PostgreSQL, SQL Server and SQLite (checked on the engines) and Redshift
// (documented).
func SlashTruncates(d keywords.SQLDialect) bool {
	switch d {
	case keywords.DialectPostgreSQL, keywords.DialectSQLServer, keywords.DialectSQLite, keywords.DialectRedshift:
		return true
	}
	return false
}

// SlashExact reports whether / of two integers divides exactly in d (7 / 2 is
// 3.5): MySQL, MariaDB, Oracle and ClickHouse (checked on the engines),
// Snowflake and BigQuery (documented).
func SlashExact(d keywords.SQLDialect) bool {
	switch d {
	case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectOracle, keywords.DialectClickHouse,
		keywords.DialectSnowflake, keywords.DialectBigQuery:
		return true
	}
	return false
}

// exactSlashStep returns the rewrite of / between two whole-number operands
// from a dialect where it divides exactly (SlashExact: 7 / 2 is 3.5) to one
// where it truncates (SlashTruncates: 3). The dividend is made a decimal (a
// float in SQLite) first, so the target divides exactly too:
//
//	MySQL:      SELECT 7 / 2
//	PostgreSQL: SELECT 7 * 1.0 / 2
//
// It runs before intDivStep, whose SQL Server and SQLite forms of a DIV b are
// a / b and must keep truncating. An operand of unknown type, such as a
// column, is left as written: the tree cannot tell an integer column from a
// decimal one.
func exactSlashStep(from, to keywords.SQLDialect) (step, bool) {
	if !SlashExact(from) || !SlashTruncates(to) {
		return step{}, false
	}
	whole := func(e ast.Expression) bool {
		if isIntegerTyped(e) {
			return true
		}
		// a DIV b is a whole number in MySQL, MariaDB and ClickHouse.
		b, ok := unparen(e).(*ast.BinaryExpression)
		return ok && hasDiv(from) && isDiv(b)
	}
	pred := func(n ast.Node) bool {
		b, ok := n.(*ast.BinaryExpression)
		return ok && b != nil && b.CustomOp == nil && !b.Not && b.Operator == "/" && whole(b.Left) && whole(b.Right)
	}
	return exprStep(pred, func(e ast.Expression) (ast.Expression, error) {
		b, ok := e.(*ast.BinaryExpression)
		if !ok || !pred(b) {
			return e, nil
		}
		return PromoteDividend(b), nil
	}), true
}

// PromoteDividend forces fractional division in the target.
func PromoteDividend(b *ast.BinaryExpression) ast.Expression {
	// A multiplicative left operand (2 * 3 / 4) associates the same way
	// with * 1.0 appended; anything else is parenthesized.
	left := b.Left
	if lb, bin := left.(*ast.BinaryExpression); bin && !multiplicative(lb) {
		left = &ast.ParenthesizedExpression{Expr: left}
	}
	b.Left = &ast.BinaryExpression{Left: left, Operator: "*", Right: &ast.LiteralValue{Value: "1.0", Type: "float"}}
	return b
}

func multiplicative(b *ast.BinaryExpression) bool {
	switch strings.ToUpper(b.Operator) {
	case "*", "/", "%", "DIV", "MOD":
		return b.CustomOp == nil && !b.Not
	}
	return false
}

// IsIntSlash reports whether n is a / whose operands are both whole numbers.
func IsIntSlash(n ast.Node) bool {
	b, ok := n.(*ast.BinaryExpression)
	return ok && b != nil && b.CustomOp == nil && !b.Not && b.Operator == "/" &&
		isWhole(b.Left) && isWhole(b.Right)
}

// isWhole reports whether e is a whole number in a dialect where / truncates:
// an integer-typed operand or a quotient of two, either as written or as
// intSlashStep rewrote it (a DIV b, TRUNC(a / b), DIV(a, b)), since operands
// are rewritten first.
func isWhole(e ast.Expression) bool {
	if isIntegerTyped(e) {
		return true
	}
	switch x := unparen(e).(type) {
	case *ast.BinaryExpression:
		return x != nil && x.CustomOp == nil && !x.Not && (x.Operator == "/" || x.Operator == "DIV") &&
			isWhole(x.Left) && isWhole(x.Right)
	case *ast.FunctionCall:
		if x == nil || x.Over != nil {
			return false
		}
		if len(x.Arguments) == 2 && strings.EqualFold(x.Name, "DIV") {
			return isWhole(x.Arguments[0]) && isWhole(x.Arguments[1])
		}
		return len(x.Arguments) == 1 && strings.EqualFold(x.Name, "TRUNC") && IsIntSlash(x.Arguments[0])
	}
	return false
}

func hasDiv(d keywords.SQLDialect) bool {
	return mysqlFamily(d) || d == keywords.DialectClickHouse
}

func isDiv(n ast.Node) bool {
	b, ok := n.(*ast.BinaryExpression)
	return ok && b != nil && b.CustomOp == nil && strings.EqualFold(b.Operator, "DIV")
}
