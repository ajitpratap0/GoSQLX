// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

// StatementMarks is a set of statement indexes, used to mark the statements
// of a list that the source did not end with ";" (AST.Unterminated,
// BlockStatement.Unterminated). The zero value is the empty set. The first
// 64 indexes are held inline, so marking allocates only in a list of more
// than 64 statements.
type StatementMarks struct {
	lo   uint64
	more []uint64 // indexes 64 and up, 64 to a word
}

// Mark adds index i to the set. A negative index is ignored.
func (m *StatementMarks) Mark(i int) {
	switch {
	case i < 0:
		return
	case i < 64:
		m.lo |= 1 << uint(i)
		return
	}
	w := i/64 - 1
	for len(m.more) <= w {
		m.more = append(m.more, 0)
	}
	m.more[w] |= 1 << uint(i%64)
}

// Has reports whether index i is in the set.
func (m *StatementMarks) Has(i int) bool {
	switch {
	case m == nil || i < 0:
		return false
	case i < 64:
		return m.lo&(1<<uint(i)) != 0
	}
	w := i/64 - 1
	return w < len(m.more) && m.more[w]&(1<<uint(i%64)) != 0
}

// Any reports whether the set holds an index.
func (m *StatementMarks) Any() bool {
	if m == nil {
		return false
	}
	if m.lo != 0 {
		return true
	}
	for _, w := range m.more {
		if w != 0 {
			return true
		}
	}
	return false
}
