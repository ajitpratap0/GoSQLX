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

// LiteralExtras records the uncommon string literal metadata.
type LiteralExtras struct {
	// Prefix is the introducer written before a string literal's opening
	// quote, as it appeared in the source: N for a national string, X or B for
	// a hex or bit string, a MySQL character-set introducer such as
	// _utf8mb4, or a BigQuery r (raw string), b (bytes) or rb (raw bytes).
	// Empty for a plain string. Only meaningful when Type is STRING.
	Prefix string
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
}

// FunctionExtras holds dialect aggregate clauses.
type FunctionExtras struct {
	Separator *LiteralValue // MySQL/MariaDB GROUP_CONCAT(... SEPARATOR 'str'); nil when absent
	Keep      *KeepClause   // Oracle KEEP (DENSE_RANK FIRST|LAST ORDER BY ...); nil when absent
	// All is set for the ALL set quantifier written before the arguments:
	// COUNT(ALL x). It is the counterpart of FunctionCall.Distinct.
	All bool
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
}

// BinaryExtras holds dialect pattern-matching metadata.
type BinaryExtras struct {
	// Escape is the ESCAPE character expression of a LIKE / ILIKE /
	// SIMILAR TO pattern match (a LIKE 'x!%' ESCAPE '!'); nil when absent.
	Escape Expression
}

// rawLiteralExtras and bigQueryLiteralExtras are immutable. Their addresses
// never escape through an accessor.
var (
	rawLiteralExtras      = LiteralExtras{RawBackslash: true}
	bigQueryLiteralExtras = LiteralExtras{BackslashQuote: true}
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
	return x == &rawLiteralExtras || x == &bigQueryLiteralExtras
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

// setFlags stores both escape flags without allocating metadata for a
// prefix-free literal: the result is nil or a shared value whenever it can be.
func (n *LiteralValue) setFlags(raw, quote bool) {
	if n.extras != nil && !isSharedLiteralExtras(n.extras) {
		n.extras.RawBackslash = raw
		n.extras.BackslashQuote = quote
		return
	}
	switch (LiteralExtras{RawBackslash: raw, BackslashQuote: quote}) {
	case LiteralExtras{}:
		n.extras = nil
	case rawLiteralExtras:
		n.extras = &rawLiteralExtras
	case bigQueryLiteralExtras:
		n.extras = &bigQueryLiteralExtras
	default:
		fresh := LiteralExtras{RawBackslash: raw, BackslashQuote: quote}
		n.extras = &fresh
	}
}

// SetRawBackslash records the string escape mode without allocating metadata
// for a prefix-free literal. Prefixes continue to use private mutable storage.
func (n *LiteralValue) SetRawBackslash(raw bool) {
	n.setFlags(raw, n.DialectExtras().BackslashQuote)
}

// SetBackslashQuote records that a quote inside the text is written \'
// (BigQuery) instead of doubled, without allocating metadata for a
// prefix-free literal.
func (n *LiteralValue) SetBackslashQuote(on bool) {
	n.setFlags(n.DialectExtras().RawBackslash, on)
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
func (s *SelectStatement) DialectExtras() SelectExtras { return s.extras() }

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
