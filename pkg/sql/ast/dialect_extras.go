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

// LiteralExtras records the uncommon literal metadata: string introducers
// and escaping, and the source position of a placeholder.
type LiteralExtras struct {
	// Prefix is the introducer written before a string literal's opening
	// quote, as it appeared in the source: N for a national string, X or B for
	// a hex or bit string, a MySQL character-set introducer such as
	// _utf8mb4, or a BigQuery r (raw string), b (bytes) or rb (raw bytes).
	// Empty for a plain string. Only meaningful when Type is STRING.
	Prefix string
	// Charset is a MySQL / MariaDB character-set introducer written, with a
	// space, before a hexadecimal or bit value: _latin1 X'41', _binary 0x41.
	// A string literal keeps its introducer in Prefix instead. Empty when
	// absent; any literal type may carry it.
	Charset string
	// RawBackslash is set when the literal came from a dialect in which a
	// backslash inside a string is an ordinary character (PostgreSQL standard
	// strings, Oracle, SQLite, SQL Server). Such a literal is written back
	// without doubling backslashes or turning line breaks into escapes.
	// Only meaningful when Type is STRING.
	RawBackslash bool
	// BackslashQuote is set for a BigQuery string, where a quote inside the
	// text is written \' (a doubled '' is two adjacent literals there). Only
	// meaningful when Type is STRING and RawBackslash is unset.
	BackslashQuote bool
	// RawControl is set on a string literal from MySQL or MariaDB that was
	// written with a real line break inside the quotes. A line break is then
	// written as the character itself, not as \n or \r: the escape reads back
	// as two characters under NO_BACKSLASH_ESCAPES, while the raw character
	// is valid with or without it. Backslashes are still doubled. Only
	// meaningful when Type is STRING and RawBackslash is false; it is not part
	// of the JSON form.
	RawControl bool
	// BytesFirst marks a BigQuery raw bytes literal written br'..' (bytes
	// introducer first); Prefix is rb for both orders. SQL() writes the
	// order back; ClearSourceSpellings writes rb.
	BytesFirst bool
	// Pieces records a run of adjacent string literals ('a' 'b', MySQL,
	// MariaDB, PostgreSQL), which the parser merges into one literal whose
	// value is their concatenation; nil for a single literal. SQL() writes
	// the pieces back as written. It is a pointer so LiteralExtras stays
	// comparable.
	Pieces *StringPieces
	// pos is the source position of a placeholder (?, ?1, $1, :name,
	// @name, ...), set by NewPlaceholder; nil for every other literal. It is
	// read with LiteralValue.SourcePos and is not part of the JSON form.
	pos *models.Location
}

// NewPlaceholder returns a placeholder literal (Type "placeholder") that
// records its source position, read back with SourcePos. The literal, its
// metadata and the position share one allocation.
func NewPlaceholder(value string, pos models.Location) *LiteralValue {
	b := &struct {
		lit LiteralValue
		x   LiteralExtras
		pos models.Location
	}{lit: LiteralValue{Value: value, Type: "placeholder"}, pos: pos}
	b.x.pos = &b.pos
	b.lit.extras = &b.x
	return &b.lit
}

// SourcePos returns the source position of a placeholder literal made by
// NewPlaceholder (the parser makes every placeholder that way), or the zero
// Location for any other literal.
func (n *LiteralValue) SourcePos() models.Location {
	if n == nil {
		return models.Location{}
	}
	if p := n.extrasRO().pos; p != nil {
		return *p
	}
	return models.Location{}
}

// StringPieces holds the decoded text of each literal of a run of adjacent
// string literals. OnLines reports that a line break separated two of them
// in the source (PostgreSQL requires one); they are then written on
// separate lines, otherwise separated by a space.
type StringPieces struct {
	Texts   []string
	OnLines bool
}

// NthValueOrigin specifies which end of the window supplies the first value.
type NthValueOrigin uint8

const (
	NthValueFromFirst NthValueOrigin = iota + 1
	NthValueFromLast
)

// FunctionExtras holds dialect aggregate clauses.
type FunctionExtras struct {
	OpenXML      []OpenXMLColumn
	OpenXMLTable Expression    // alternative schema source for OPENXML
	Separator    *LiteralValue // MySQL/MariaDB GROUP_CONCAT(... SEPARATOR 'str'); nil when absent
	Keep         *KeepClause   // Oracle KEEP (DENSE_RANK FIRST|LAST ORDER BY ...); nil when absent
	// All is set for the ALL set quantifier written before the arguments:
	// COUNT(ALL x). It is the counterpart of FunctionCall.Distinct.
	All bool
	// Approximate is Redshift's APPROXIMATE COUNT(DISTINCT x).
	Approximate        bool
	LimitComma         bool // MariaDB aggregate LIMIT offset, count
	DynamicIdentifier  bool // Snowflake IDENTIFIER(name)(args); name is in Parameters
	NamedObjectBinding bool // Snowflake TABLE(:name) or IDENTIFIER(:name)
	// Tail holds the clauses written after the arguments (and any ORDER BY)
	// inside the parentheses, as KeywordArgument values: JSON_VALUE(doc, p
	// RETURNING SIGNED NULL ON EMPTY), JSON_QUERY(.. WITH ARRAY WRAPPER),
	// JSON_ARRAYAGG(x RETURNING CLOB), JSON_SERIALIZE(doc PRETTY). Empty when
	// the call has none.
	Tail []Expression
	// TypeArgs is the BigQuery type argument list written between a
	// constructor's name and its arguments, STRUCT<x INT64, y STRING>(1, 'a'),
	// from "<" to the closing ">". Empty when absent.
	TypeArgs string
	// BareName writes Name as is, without quoting it when it is a reserved
	// word: the BigQuery subscript index arr[OFFSET(i)] names OFFSET, which
	// no other position accepts unquoted.
	BareName bool
	// NullsInside is the BigQuery IGNORE NULLS / RESPECT NULLS written inside
	// an aggregate's parentheses, after the arguments:
	// ARRAY_AGG(x IGNORE NULLS). Other values are not written.
	NullsInside string
	// NullsAfterOrder marks a NullsInside written after the ORDER BY of the
	// call, its place in DuckDB: first(x ORDER BY y IGNORE NULLS).
	NullsAfterOrder bool
	NthValueFrom    NthValueOrigin // explicit FROM FIRST or FROM LAST on NTH_VALUE
	// FilterBare marks a Filter written without WHERE, as DuckDB allows:
	// count(*) FILTER (a > 1).
	FilterBare bool
	// HavingKind (MAX or MIN) and Having are the BigQuery
	// ANY_VALUE(x HAVING MAX y) clause; Having is nil when absent.
	HavingKind string
	Having     Expression
	// Limit is the BigQuery or MariaDB LIMIT n after an aggregate's ORDER BY:
	// ARRAY_AGG(x ORDER BY y LIMIT 10). nil when absent.
	Limit  Expression
	Offset Expression // MariaDB aggregate LIMIT n OFFSET m
	// DBLink is the Oracle database link of a call in an expression,
	// pkg.f@remote_db(1), without the "@". Empty when absent. The link of a
	// table function in FROM is TableModifiers.DBLink.
	DBLink string
}

// BinaryExtras holds dialect pattern-matching metadata.
type BinaryExtras struct {
	SpacedNotNull bool // SQLite postfix NOT NULL
	// Escape is the ESCAPE character expression of a LIKE / ILIKE /
	// SIMILAR TO pattern match (a LIKE 'x!%' ESCAPE '!'); nil when absent.
	Escape Expression
	// CompoundAssignment marks the value of SQL Server's SET a += b, held as
	// a + b (see NewCompoundAssignment).
	CompoundAssignment bool
	// LambdaKeyword records a Lambda written in DuckDB's keyword form,
	// LAMBDA x, y: x + y, instead of (x, y) -> x + y.
	LambdaKeyword bool
}

// rawLiteralExtras, bigQueryLiteralExtras and mysqlLiteralExtras are
// immutable. Their addresses never escape through an accessor.
var (
	rawLiteralExtras      = LiteralExtras{RawBackslash: true}
	bigQueryLiteralExtras = LiteralExtras{BackslashQuote: true}
	mysqlLiteralExtras    = LiteralExtras{RawControl: true}
)

// DialectExtras returns a copy of the literal's string metadata. Mutating the
// returned value cannot affect this literal or another literal.
func (n *LiteralValue) DialectExtras() LiteralExtras {
	if n.extras != nil {
		return *n.extras
	}
	return LiteralExtras{}
}

// isSharedLiteralExtras reports whether x is one of the immutable shared
// values.
func isSharedLiteralExtras(x *LiteralExtras) bool {
	return x == &rawLiteralExtras || x == &bigQueryLiteralExtras || x == &mysqlLiteralExtras
}

// EnsureExtras returns mutable metadata, allocating it on first use or copying
// immutable shared metadata before any mutation.
func (n *LiteralValue) EnsureExtras() *LiteralExtras {
	if n.extras == nil {
		n.extras = &LiteralExtras{}
	}
	if isSharedLiteralExtras(n.extras) {
		x := *n.extras
		n.extras = &x
	}
	return n.extras
}

// setFlags stores the escape flags without allocating metadata for a
// prefix-free literal: the result is nil or a shared value whenever it can be.
func (n *LiteralValue) setFlags(x LiteralExtras) {
	if n.extras != nil && !isSharedLiteralExtras(n.extras) {
		n.extras.RawBackslash = x.RawBackslash
		n.extras.BackslashQuote = x.BackslashQuote
		n.extras.RawControl = x.RawControl
		return
	}
	switch x {
	case LiteralExtras{}:
		n.extras = nil
	case rawLiteralExtras:
		n.extras = &rawLiteralExtras
	case bigQueryLiteralExtras:
		n.extras = &bigQueryLiteralExtras
	case mysqlLiteralExtras:
		n.extras = &mysqlLiteralExtras
	default:
		fresh := x
		n.extras = &fresh
	}
}

// escapeFlags returns the literal's escape flags without its prefix.
func (n *LiteralValue) escapeFlags() LiteralExtras {
	x := n.extrasRO()
	return LiteralExtras{RawBackslash: x.RawBackslash, BackslashQuote: x.BackslashQuote, RawControl: x.RawControl}
}

// SetRawBackslash records the string escape mode without allocating metadata
// for a prefix-free literal. Prefixes continue to use private mutable storage.
func (n *LiteralValue) SetRawBackslash(raw bool) {
	x := n.escapeFlags()
	x.RawBackslash = raw
	n.setFlags(x)
}

// SetBackslashQuote records that a quote inside the text is written \'
// (BigQuery) instead of doubled, without allocating metadata for a
// prefix-free literal.
func (n *LiteralValue) SetBackslashQuote(on bool) {
	x := n.escapeFlags()
	x.BackslashQuote = on
	n.setFlags(x)
}

// SetRawControl records whether line breaks in the literal are written as
// the characters themselves (see LiteralExtras.RawControl) without
// allocating metadata for a prefix-free literal.
func (n *LiteralValue) SetRawControl(on bool) {
	x := n.escapeFlags()
	x.RawControl = on
	n.setFlags(x)
}

// DialectExtras returns a copy of the optional dialect metadata, or a zero
// value when absent. Use EnsureExtras to modify metadata on this node.
func (n *FunctionCall) DialectExtras() FunctionExtras {
	if n.Extras != nil {
		return *n.Extras
	}
	return FunctionExtras{}
}

// EnsureExtras returns mutable metadata, allocating it on first use.
func (n *FunctionCall) EnsureExtras() *FunctionExtras {
	if n.Extras == nil {
		n.Extras = &FunctionExtras{}
	}
	return n.Extras
}

// DialectExtras returns a copy of the optional dialect metadata, or a zero
// value when absent. Use EnsureExtras to modify metadata on this node.
func (n *BinaryExpression) DialectExtras() BinaryExtras {
	if n.Extras != nil {
		return *n.Extras
	}
	return BinaryExtras{}
}

// EnsureExtras returns mutable metadata, allocating it on first use.
func (n *BinaryExpression) EnsureExtras() *BinaryExtras {
	if n.Extras == nil {
		n.Extras = &BinaryExtras{}
	}
	return n.Extras
}

// DialectExtras returns a copy of the optional dialect metadata, or a zero
// value when absent. Use EnsureExtras to modify metadata on this node.
func (n *InsertStatement) DialectExtras() InsertDialectFields {
	if n.Extras != nil {
		return *n.Extras
	}
	return InsertDialectFields{}
}

// EnsureExtras returns mutable metadata, allocating it on first use.
func (n *InsertStatement) EnsureExtras() *InsertDialectFields {
	if n.Extras == nil {
		n.Extras = &InsertDialectFields{}
	}
	return n.Extras
}

// DialectExtras returns a copy of the SELECT dialect clauses. Use EnsureExtras
// to modify clauses on this node.
func (s *SelectStatement) DialectExtras() SelectExtras { return *s.extrasRO() }

// DialectModifiers returns a copy of the optional table modifiers. Use
// EnsureModifiers to modify modifiers on this node.
func (t *TableReference) DialectModifiers() TableModifiers {
	if t.Modifiers != nil {
		return *t.Modifiers
	}
	return TableModifiers{}
}

// EnsureModifiers returns mutable modifiers, allocating them on first use.
func (t *TableReference) EnsureModifiers() *TableModifiers {
	if t.Modifiers == nil {
		t.Modifiers = &TableModifiers{}
	}
	return t.Modifiers
}
