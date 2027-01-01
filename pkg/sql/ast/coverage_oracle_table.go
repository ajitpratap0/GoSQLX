// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// BlockchainTableOptions holds the retention, hash algorithm and data-format
// clauses of an Oracle CREATE BLOCKCHAIN TABLE statement.
type BlockchainTableOptions struct {
	DropIdleDays    string // NO DROP UNTIL n DAYS IDLE; empty for permanent
	DeleteAfterDays string // NO DELETE UNTIL n DAYS AFTER INSERT; empty for permanent
	DeleteLocked    bool
	HashAlgorithm   string
	HashVersion     string
}

func (*BlockchainTableOptions) expressionNode() {}

// TokenLiteral identifies the options that follow a blockchain table.
func (*BlockchainTableOptions) TokenLiteral() string { return "NO DROP" }

// Children returns nil because the options hold only scalar settings.
func (*BlockchainTableOptions) Children() []Node { return nil }

// SQL renders the options with uppercase keywords.
func (b *BlockchainTableOptions) SQL() string {
	if b == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	b.writeWithStyle(buf, DDLStyle{})
	return buf.String()
}

func (b *BlockchainTableOptions) writeWithStyle(buf *bytes.Buffer, st DDLStyle) {
	st.writeKw(buf, "NO DROP")
	if isDecimalDigits(b.DropIdleDays) {
		st.writeKw(buf, " UNTIL ")
		buf.WriteString(b.DropIdleDays)
		st.writeKw(buf, " DAYS IDLE")
	}
	st.writeKw(buf, " NO DELETE")
	if isDecimalDigits(b.DeleteAfterDays) {
		st.writeKw(buf, " UNTIL ")
		buf.WriteString(b.DeleteAfterDays)
		st.writeKw(buf, " DAYS AFTER INSERT")
	}
	if b.DeleteLocked {
		st.writeKw(buf, " LOCKED")
	}
	st.writeKw(buf, " HASHING USING ")
	writeQuotedIdentifier(buf, b.HashAlgorithm)
	st.writeKw(buf, " VERSION ")
	writeQuotedIdentifier(buf, b.HashVersion)
}

// AnnotationsClause holds the metadata entries of an Oracle ANNOTATIONS list
// on a table, column, or index.
type AnnotationsClause struct {
	Entries []Annotation
}

// Annotation is a metadata name and its optional string value.
type Annotation struct {
	Name  Ident
	Value Expression
}

func (*AnnotationsClause) expressionNode() {}

// TokenLiteral returns the keyword preceding the annotation list.
func (*AnnotationsClause) TokenLiteral() string { return "ANNOTATIONS" }

// Children returns the entries of the list.
func (a *AnnotationsClause) Children() []Node {
	children := make([]Node, len(a.Entries))
	for i := range a.Entries {
		children[i] = &a.Entries[i]
	}
	return children
}

// TokenLiteral returns the annotation name.
func (a *Annotation) TokenLiteral() string { return a.Name.Name }

// Children returns the name and optional value, in order.
func (a *Annotation) Children() []Node {
	return appendExprChild([]Node{&a.Name}, a.Value)
}

// SQL renders the parenthesized entry list. The containing column or option
// writes the ANNOTATIONS keyword.
func (a *AnnotationsClause) SQL() string {
	if a == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *AnnotationsClause) writeSQL(buf *bytes.Buffer) {
	if a == nil {
		return
	}
	buf.WriteByte('(')
	for i := range a.Entries {
		if i > 0 {
			buf.WriteString(", ")
		}
		entry := &a.Entries[i]
		writeTableAliasQ(buf, entry.Name.Name, entry.Name.Quote)
		if entry.Value != nil {
			buf.WriteByte(' ')
			writeExpr(buf, entry.Value)
		}
	}
	buf.WriteByte(')')
}
