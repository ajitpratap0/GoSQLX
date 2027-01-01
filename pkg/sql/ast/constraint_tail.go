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

import (
	"bytes"
	"strings"
)

// ConstraintTail holds the characteristics written after a column or table
// constraint: PostgreSQL NOT VALID, NO INHERIT, INCLUDE (cols), WITH (storage
// parameters) and USING INDEX; Oracle ENABLE / DISABLE / VALIDATE / NOVALIDATE
// / RELY and USING INDEX; MySQL index options (COMMENT, VISIBLE, INVISIBLE,
// WITH PARSER, KEY_BLOCK_SIZE); SQLite ON CONFLICT and the ASC / DESC of an
// inline PRIMARY KEY; SQL Server WITH (index options) and ON filegroup. The
// DEFERRABLE / INITIALLY clauses live in TableConstraint.Deferrable (table
// constraints) or in constraints of their own (column constraints).
type ConstraintTail struct {
	// NoInherit is PostgreSQL NO INHERIT and NotValid is NOT VALID.
	NoInherit bool
	NotValid  bool
	// Order is the ASC or DESC after an inline SQLite PRIMARY KEY.
	Order string
	// OnConflict is the SQLite conflict action: ROLLBACK, ABORT, FAIL,
	// IGNORE or REPLACE.
	OnConflict string
	// State is the space separated Oracle / MySQL state words in source
	// order: ENABLE, DISABLE, VALIDATE, NOVALIDATE, RELY, NORELY, ENFORCED,
	// NOT ENFORCED.
	State string
	// Include is the PostgreSQL INCLUDE (cols) list, with the delimiters of
	// each entry in IncludeQuotes.
	Include       []string
	IncludeQuotes []NameQuote
	// With is the verbatim "(name = value, ...)" of WITH (...) storage or
	// index options.
	With string
	// UsingIndex is the USING INDEX clause.
	UsingIndex *ConstraintUsingIndex
	// Filegroup is the SQL Server ON filegroup (or partition scheme) and
	// FilegroupArgs the verbatim "(column)" of a partition scheme.
	Filegroup      string
	FilegroupQuote NameQuote
	FilegroupArgs  string
	// Options are the MySQL index options in source order.
	Options []ConstraintIndexOption
	// SQLServer holds the structured SQL Server storage clauses.
	SQLServer *SQLServerConstraintOptions
}

// ConstraintUsingIndex is a USING INDEX clause: PostgreSQL "UNIQUE USING INDEX name"
// (no key parts), and Oracle / PostgreSQL "USING INDEX [name | TABLESPACE
// ts | (create index ...)]".
type ConstraintUsingIndex struct {
	Name            string
	NameQuote       NameQuote
	nameDots        NameDots
	Tablespace      string
	TablespaceQuote NameQuote
	// Args is the verbatim parenthesised text of an Oracle
	// "USING INDEX (CREATE INDEX ...)".
	Args string
	// Options are Oracle physical attributes. Index is an inline CREATE INDEX.
	Options []TableOption
	Index   *CreateIndexStatement
}

// ConstraintIndexOption is one MySQL index option. Name is COMMENT, VISIBLE,
// INVISIBLE, WITH PARSER, KEY_BLOCK_SIZE, ENGINE_ATTRIBUTE or
// SECONDARY_ENGINE_ATTRIBUTE; Value the parser name or number and Expr the
// string literal of COMMENT and the *_ATTRIBUTE options.
type ConstraintIndexOption struct {
	Name  string
	Value string
	Expr  Expression
}

// ExcludeConstraint is the payload of a PostgreSQL EXCLUDE constraint:
// EXCLUDE [USING method] (element WITH operator, ...) [WHERE (predicate)].
type ExcludeConstraint struct {
	AccessMethod string
	Elems        []ExcludeElement
	Where        Expression
}

func (e *ExcludeConstraint) children() []Node {
	if e == nil {
		return nil
	}
	var out []Node
	for i := range e.Elems {
		if e.Elems[i].Expr != nil {
			out = append(out, e.Elems[i].Expr)
		}
	}
	if e.Where != nil {
		out = append(out, e.Where)
	}
	return out
}

// DefaultForConstraint is the payload of a SQL Server "DEFAULT expression
// FOR column" constraint; ColumnQuote records the delimiters of Column.
type DefaultForConstraint struct {
	Default     Expression
	Column      string
	ColumnQuote NameQuote
}

// ExcludeElement is one "element WITH operator" item of a PostgreSQL EXCLUDE
// constraint. Expr is a column Identifier or a parenthesised expression;
// Suffix the operator class and ASC / DESC / NULLS FIRST|LAST words as
// written; Op the operator.
type ExcludeElement struct {
	Expr   Expression
	Suffix string
	Op     string
}

var (
	conflictKeywords    = []string{"ROLLBACK", "ABORT", "FAIL", "IGNORE", "REPLACE"}
	constraintStateWord = []string{
		"ENABLE", "DISABLE", "VALIDATE", "NOVALIDATE", "RELY", "NORELY", "ENFORCED", "NOT",
	}
	indexOptionNames = []string{
		"M", "DISTANCE",
		"COMMENT", "VISIBLE", "INVISIBLE", "WITH PARSER", "KEY_BLOCK_SIZE",
		"ENGINE_ATTRIBUTE", "SECONDARY_ENGINE_ATTRIBUTE",
	}
	matchKeywords = []string{"FULL", "PARTIAL", "SIMPLE"}
)

// MatchText returns the MATCH type of a REFERENCES clause when it is one of
// FULL, PARTIAL, SIMPLE or a bare word (SQLite accepts any name) and ""
// otherwise.
func MatchText(s string) string {
	if keywordOneOf(s, matchKeywords) != "" || isShowWord(s) {
		return s
	}
	return ""
}

func (t *ConstraintTail) release(mode releaseMode) {
	if t == nil {
		return
	}
	if u := t.UsingIndex; u != nil {
		resetTableOptions(u.Options, mode)
		if u.Index != nil {
			releaseStatement(u.Index, mode)
		}
	}
	if x := t.SQLServer; x != nil {
		if x.On != nil && x.On.PartitionColumn != nil {
			releaseExpression(x.On.PartitionColumn, mode)
		}
		releaseExpression(x.Filter, mode)
	}
	for i := range t.Options {
		releaseExpression(t.Options[i].Expr, mode)
	}
}

func (t *ConstraintTail) children() []Node {
	if t == nil {
		return nil
	}
	var out []Node
	if u := t.UsingIndex; u != nil {
		for i := range u.Options {
			out = append(out, &u.Options[i])
		}
		if u.Index != nil {
			out = append(out, u.Index)
		}
	}
	if x := t.SQLServer; x != nil {
		if x.On != nil && x.On.PartitionColumn != nil {
			out = append(out, x.On.PartitionColumn)
		}
		if x.Filter != nil {
			out = append(out, x.Filter)
		}
		if x.Connection != nil {
			for i := range x.Connection.Pairs {
				pair := &x.Connection.Pairs[i]
				out = append(out, &pair.From, &pair.To)
			}
		}
	}
	for _, o := range t.Options {
		if o.Expr != nil {
			out = append(out, o.Expr)
		}
	}
	return out
}

// writeStateWords writes the validated state words of a constraint.
func writeStateWords(buf *bytes.Buffer, s string) {
	words := strings.Fields(s)
	for i, w := range words {
		if keywordOneOf(w, constraintStateWord) == "" {
			return
		}
		// NOT is only valid as the start of NOT ENFORCED.
		if strings.EqualFold(w, "NOT") && (i+1 >= len(words) || !strings.EqualFold(words[i+1], "ENFORCED")) {
			return
		}
	}
	for _, w := range words {
		buf.WriteByte(' ')
		buf.WriteString(w)
	}
}

func writeUsingIndex(buf *bytes.Buffer, u *ConstraintUsingIndex) {
	buf.WriteString(" USING INDEX")
	switch {
	case u.Name != "":
		buf.WriteByte(' ')
		writeQualifiedNameDots(buf, u.Name, u.NameQuote, u.NameDots())
	case u.Tablespace != "":
		buf.WriteString(" TABLESPACE ")
		writeTableAliasQ(buf, u.Tablespace, u.TablespaceQuote)
	case u.Index != nil:
		buf.WriteString(" (")
		writeCreateIndex(buf, u.Index, DDLStyle{})
		buf.WriteByte(')')
	case len(u.Options) > 0:
		writeIndexOptions(buf, u.Options, DDLStyle{})
	case u.Args != "":
		buf.WriteByte(' ')
		writeRawArgs(buf, u.Args)
	}
}

func writeIndexOption(buf *bytes.Buffer, o *ConstraintIndexOption) {
	name := keywordOneOf(o.Name, indexOptionNames)
	if name == "" {
		return
	}
	switch strings.ToUpper(name) {
	case "VISIBLE", "INVISIBLE":
		buf.WriteString(" " + name)
	case "WITH PARSER":
		if isShowWord(o.Value) {
			buf.WriteString(" WITH PARSER " + o.Value)
		}
	case "M":
		if isDigits(o.Value) {
			buf.WriteString(" M = " + o.Value)
		}
	case "DISTANCE":
		if strings.EqualFold(o.Value, "cosine") || strings.EqualFold(o.Value, "euclidean") {
			buf.WriteString(" DISTANCE = " + o.Value)
		}
	case "KEY_BLOCK_SIZE":
		if isDigits(o.Value) {
			buf.WriteString(" KEY_BLOCK_SIZE = " + o.Value)
		}
	default: // COMMENT and the *_ATTRIBUTE options take a string
		if o.Expr != nil {
			buf.WriteString(" " + name + " ")
			writeExpr(buf, o.Expr)
		}
	}
}

// writeConstraintTail writes the characteristics of t after the constraint
// body. A nil t writes nothing.
func writeConstraintTail(buf *bytes.Buffer, t *ConstraintTail) {
	if t == nil {
		return
	}
	if o := keywordOneOf(t.Order, sortDirectionKeywords); o != "" {
		buf.WriteString(" " + o)
	}
	if len(t.Include) > 0 {
		buf.WriteString(" INCLUDE (")
		writeColumnNameListQ(buf, t.Include, t.IncludeQuotes)
		buf.WriteByte(')')
	}
	for i := range t.Options {
		writeIndexOption(buf, &t.Options[i])
	}
	if t.With != "" && rawTextIsPlain(t.With) {
		buf.WriteString(" WITH " + t.With)
	}
	if t.UsingIndex != nil {
		writeUsingIndex(buf, t.UsingIndex)
	}
	if t.Filegroup != "" {
		buf.WriteString(" ON ")
		writeTableAliasQ(buf, t.Filegroup, t.FilegroupQuote)
		writeRawArgs(buf, t.FilegroupArgs)
	}
	if t.SQLServer != nil {
		t.SQLServer.writeSQL(buf)
	}
	if c := keywordOneOf(t.OnConflict, conflictKeywords); c != "" {
		buf.WriteString(" ON CONFLICT " + c)
	}
	if t.NoInherit {
		buf.WriteString(" NO INHERIT")
	}
	if t.NotValid {
		buf.WriteString(" NOT VALID")
	}
	writeStateWords(buf, t.State)
}

func writeExcludeElements(buf *bytes.Buffer, elems []ExcludeElement) {
	buf.WriteByte('(')
	for i := range elems {
		e := &elems[i]
		if i > 0 {
			buf.WriteString(", ")
		}
		if _, ok := e.Expr.(*Identifier); ok {
			writeExpr(buf, e.Expr)
		} else {
			buf.WriteByte('(')
			writeExpr(buf, e.Expr)
			buf.WriteByte(')')
		}
		if e.Suffix != "" && excludeSuffixIsPlain(e.Suffix) {
			buf.WriteString(" " + e.Suffix)
		}
		buf.WriteString(" WITH ")
		if excludeOperatorIsPlain(e.Op) {
			buf.WriteString(e.Op)
		}
	}
	buf.WriteByte(')')
}

// excludeSuffixIsPlain reports whether s is a run of bare words (an operator
// class, ASC, DESC, NULLS FIRST / LAST).
func excludeSuffixIsPlain(s string) bool {
	for _, w := range strings.Fields(s) {
		if !qualifiedNameTextIsPlain(w) {
			return false
		}
	}
	return true
}

// excludeOperatorIsPlain reports whether s is made of operator characters.
func excludeOperatorIsPlain(s string) bool {
	if body, ok := strings.CutPrefix(s, "OPERATOR("); ok {
		// OPERATOR(schema.op): dotted plain names, then operator characters.
		body, ok = strings.CutSuffix(body, ")")
		if !ok || body == "" {
			return false
		}
		for i := 0; i < len(body); i++ {
			c := body[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c == '.') &&
				!strings.ContainsRune("+-*/<>=~!@#%^&|?", rune(c)) {
				return false
			}
		}
		return !strings.Contains(body, "--") && !strings.Contains(body, "/*")
	}
	if s == "" || strings.Contains(s, "--") || strings.Contains(s, "/*") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune("+-*/<>=~!@#%^&|?", rune(s[i])) {
			return false
		}
	}
	return true
}

// HasIndexOption reports whether t already carries the MySQL index option
// group: "VISIBILITY" (VISIBLE or INVISIBLE) or an option name such as
// COMMENT or KEY_BLOCK_SIZE. It is false for a nil t.
func (t *ConstraintTail) HasIndexOption(group string) bool {
	if t == nil {
		return false
	}
	for i := range t.Options {
		n := strings.ToUpper(t.Options[i].Name)
		if n == group || (group == "VISIBILITY" && (n == "VISIBLE" || n == "INVISIBLE")) {
			return true
		}
	}
	return false
}
