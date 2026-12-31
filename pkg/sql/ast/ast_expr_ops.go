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

package ast

import "github.com/ajitpratap0/GoSQLX/pkg/models"

// AtTimeZoneExpression represents the postfix AT TIME ZONE operator
// (PostgreSQL, Snowflake, SQL Server AT TIME ZONE, Oracle):
//
//	created_at AT TIME ZONE 'UTC'
//
// Chained uses nest to the left: a AT TIME ZONE 'UTC' AT TIME ZONE 'PST' is
// AtTimeZone(AtTimeZone(a, 'UTC'), 'PST').
type AtTimeZoneExpression struct {
	Expr Expression
	Zone Expression      // nil for the Oracle form AT LOCAL
	Pos  models.Location // Source position of the AT keyword
	// Local is set for Oracle and PostgreSQL AT LOCAL, which converts to the session time
	// zone and takes no zone operand.
	Local bool
}

func (a *AtTimeZoneExpression) expressionNode()     {}
func (a AtTimeZoneExpression) TokenLiteral() string { return "AT TIME ZONE" }
func (a AtTimeZoneExpression) Children() []Node {
	var nodes []Node
	if a.Expr != nil {
		nodes = append(nodes, a.Expr)
	}
	if a.Zone != nil {
		nodes = append(nodes, a.Zone)
	}
	return nodes
}

// CollateExpression represents the postfix COLLATE operator:
//
//	name COLLATE "C"          (PostgreSQL)
//	x COLLATE utf8mb4_bin     (MySQL / MariaDB)
//	a COLLATE Latin1_General_CI_AS (SQL Server)
//	a COLLATE NOCASE          (SQLite)
type CollateExpression struct {
	Expr Expression
	// Schema is the qualifier of a schema-qualified collation name
	// (pg_catalog in pg_catalog."default"); empty when unqualified. The
	// parser always splits a qualified name this way so that a dot inside a
	// quoted name ("en_US.utf8") stays part of the name.
	Schema string
	// Collation is the collation name. When Schema is empty and Quoted is
	// false, a dotted Collation ("pg_catalog.default") is still written as a
	// qualified name.
	Collation string
	// Quoted records that the (last part of the) name was written as a
	// double-quoted identifier. It is re-quoted on output because PostgreSQL
	// folds a bare C to c, which is a different (nonexistent) collation.
	Quoted bool
	// Literal records a collation written as a string literal (ClickHouse
	// ORDER BY y COLLATE 'en'); it is written back as one.
	Literal bool
	Pos     models.Location // Source position of the COLLATE keyword
}

func (c *CollateExpression) expressionNode()     {}
func (c CollateExpression) TokenLiteral() string { return "COLLATE" }
func (c CollateExpression) Children() []Node {
	if c.Expr == nil {
		return nil
	}
	return []Node{c.Expr}
}

// AnyAllExpression represents a quantified comparison whose right side is an
// array-valued expression rather than a subquery:
//
//	id = ANY($1)
//	'x' = ANY(tags)
//	id <> ALL(ARRAY[1, 2])
//	id = SOME(ARRAY[1, 2])
//
// The subquery forms are AnyExpression and AllExpression. Quantifier is the
// canonical upper-case keyword: ANY, ALL or SOME.
type AnyAllExpression struct {
	Expr       Expression
	Operator   string
	Quantifier string
	Array      Expression
	// List holds the right side written as a parenthesised expression list
	// (Oracle: x = ANY (1, 2, 3)); Array is then nil.
	List []Expression
	Pos  models.Location // Source position of the quantifier keyword
}

func (a *AnyAllExpression) expressionNode() {}
func (a AnyAllExpression) TokenLiteral() string {
	if a.Quantifier == "" {
		return "ANY"
	}
	return a.Quantifier
}
func (a AnyAllExpression) Children() []Node {
	var nodes []Node
	if a.Expr != nil {
		nodes = append(nodes, a.Expr)
	}
	if a.Array != nil {
		nodes = append(nodes, a.Array)
	}
	nodes = append(nodes, nodifyExpressions(a.List)...)
	return nodes
}

// IsPredicateExpression represents an IS [NOT] test whose right side is a
// keyword phrase rather than a value: Oracle's IS [NOT] NAN and
// IS [NOT] INFINITE, and IS [NOT] JSON [VALUE|ARRAY|OBJECT|SCALAR]
// [WITH|WITHOUT UNIQUE [KEYS]] (PostgreSQL 16, Oracle):
//
//	price IS NOT NAN
//	doc IS JSON OBJECT WITH UNIQUE KEYS
//
// Predicate is the canonical upper-case keyword phrase after IS [NOT].
type IsPredicateExpression struct {
	TypeNames      []Expression // Oracle IS OF (TYPE t, ...)
	TypeKeyword    bool
	TypeBeforeList bool // IS OF TYPE (t) rather than IS OF (TYPE t)
	Expr           Expression
	Not            bool
	Predicate      string
	Pos            models.Location // Source position of the IS keyword
}

func (i *IsPredicateExpression) expressionNode()     {}
func (i IsPredicateExpression) TokenLiteral() string { return "IS" }
func (i IsPredicateExpression) Children() []Node {
	if len(i.TypeNames) > 0 {
		return appendExprChildren([]Node{i.Expr}, i.TypeNames)
	}
	if i.Expr == nil {
		return nil
	}
	return []Node{i.Expr}
}

// CurrentOfExpression represents the positioned-update condition
// WHERE CURRENT OF cursor of UPDATE and DELETE (PostgreSQL, Oracle's PL/SQL,
// SQL Server, standard SQL). Global records SQL Server's GLOBAL keyword.
type CurrentOfExpression struct {
	Cursor string
	// Quoted records a cursor name written as a quoted identifier.
	Quoted bool
	Global bool
	Pos    models.Location // Source position of the CURRENT keyword
}

func (c *CurrentOfExpression) expressionNode()     {}
func (c CurrentOfExpression) TokenLiteral() string { return "CURRENT OF" }
func (c CurrentOfExpression) Children() []Node     { return nil }

// TernaryExpression represents the ClickHouse conditional operator
// cond ? then : else.
type TernaryExpression struct {
	Cond Expression
	Then Expression
	Else Expression
	Pos  models.Location // Source position of the ? operator
}

func (t *TernaryExpression) expressionNode()     {}
func (t TernaryExpression) TokenLiteral() string { return "?" }
func (t TernaryExpression) Children() []Node {
	var nodes []Node
	if t.Cond != nil {
		nodes = append(nodes, t.Cond)
	}
	if t.Then != nil {
		nodes = append(nodes, t.Then)
	}
	if t.Else != nil {
		nodes = append(nodes, t.Else)
	}
	return nodes
}
