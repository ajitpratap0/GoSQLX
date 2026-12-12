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
	// a hex or bit string, or a MySQL character-set introducer such as
	// _utf8mb4. Empty for a plain string. Only meaningful when Type is STRING.
	Prefix string
	// RawBackslash is set when the literal came from a dialect in which a
	// backslash inside a string is an ordinary character (PostgreSQL standard
	// strings, Oracle, SQLite, SQL Server). Such a literal is written back
	// without doubling backslashes or turning line breaks into escapes.
	// Only meaningful when Type is STRING.
	RawBackslash bool
	// RawControl is set on a string literal from MySQL or MariaDB. A line
	// break inside it is written as the character itself, not as \n or \r:
	// the escape reads back as two characters under NO_BACKSLASH_ESCAPES,
	// while the raw character is valid with or without it. Backslashes are
	// still doubled. Only meaningful when Type is STRING and RawBackslash is
	// false; it is not part of the JSON form.
	RawControl bool
	// BackslashQuote is set on a string literal from BigQuery, which does not
	// read a doubled quote ('it''s'): an embedded quote is written \' instead.
	// Only meaningful when Type is STRING and RawBackslash is false; it is not
	// part of the JSON form.
	BackslashQuote bool
}

// FunctionExtras holds dialect aggregate clauses.
type FunctionExtras struct {
	Separator *LiteralValue // MySQL/MariaDB GROUP_CONCAT(... SEPARATOR 'str'); nil when absent
	Keep      *KeepClause   // Oracle KEEP (DENSE_RANK FIRST|LAST ORDER BY ...); nil when absent
}

// BinaryExtras holds dialect pattern-matching metadata.
type BinaryExtras struct {
	// Escape is the ESCAPE character expression of a LIKE / ILIKE /
	// SIMILAR TO pattern match (a LIKE 'x!%' ESCAPE '!'); nil when absent.
	Escape Expression
}

// rawLiteralExtras and mysqlLiteralExtras are immutable. Their addresses
// never escape through an accessor.
var (
	rawLiteralExtras   = LiteralExtras{RawBackslash: true}
	mysqlLiteralExtras = LiteralExtras{RawControl: true}
	bqLiteralExtras    = LiteralExtras{BackslashQuote: true}
)

func (n *LiteralValue) sharedExtras() bool {
	return n.extras == &rawLiteralExtras || n.extras == &mysqlLiteralExtras || n.extras == &bqLiteralExtras
}

// DialectExtras returns a copy of the literal's string metadata. Mutating the
// returned value cannot affect this literal or another literal.
func (n *LiteralValue) DialectExtras() LiteralExtras {
	if n.extras != nil {
		return *n.extras
	}
	return LiteralExtras{}
}

// EnsureExtras returns mutable metadata, allocating it on first use or copying
// immutable shared metadata before any mutation.
func (n *LiteralValue) EnsureExtras() *LiteralExtras {
	if n.extras == nil {
		n.extras = &LiteralExtras{}
	}
	if n.sharedExtras() {
		x := *n.extras
		n.extras = &x
	}
	return n.extras
}

// setSharedExtras points n at shared immutable metadata for a literal with
// no prefix, or at none when every flag is off.
func (n *LiteralValue) setSharedExtras(x LiteralExtras) {
	switch x {
	case LiteralExtras{}:
		n.extras = nil
	case rawLiteralExtras:
		n.extras = &rawLiteralExtras
	case mysqlLiteralExtras:
		n.extras = &mysqlLiteralExtras
	case bqLiteralExtras:
		n.extras = &bqLiteralExtras
	default:
		c := x
		n.extras = &c
	}
}

// currentFlags returns the flags of a literal whose extras are nil or shared.
func (n *LiteralValue) currentFlags() LiteralExtras {
	if n.extras == nil {
		return LiteralExtras{}
	}
	return *n.extras
}

// SetRawBackslash records the string escape mode without allocating metadata
// for a prefix-free literal. Prefixes continue to use private mutable storage.
func (n *LiteralValue) SetRawBackslash(raw bool) {
	if n.extras == nil || n.sharedExtras() {
		x := n.currentFlags()
		x.RawBackslash = raw
		n.setSharedExtras(x)
		return
	}
	n.extras.RawBackslash = raw
}

// SetRawControl records whether line breaks in the literal are written as
// the characters themselves (see LiteralExtras.RawControl) without allocating
// metadata for a prefix-free literal.
func (n *LiteralValue) SetRawControl(on bool) {
	if n.extras == nil || n.sharedExtras() {
		x := n.currentFlags()
		x.RawControl = on
		n.setSharedExtras(x)
		return
	}
	n.extras.RawControl = on
}

// SetBackslashQuote records whether an embedded quote is written \' (see
// LiteralExtras.BackslashQuote) without allocating metadata for a prefix-free
// literal.
func (n *LiteralValue) SetBackslashQuote(on bool) {
	if n.extras == nil || n.sharedExtras() {
		x := n.currentFlags()
		x.BackslashQuote = on
		n.setSharedExtras(x)
		return
	}
	n.extras.BackslashQuote = on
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
