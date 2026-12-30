// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package output

import (
	"bytes"
	"unicode/utf8"
)

// columnKindUTF16 is the SARIF run.columnKind for columns counted in UTF-16
// code units. SARIF has no value for byte columns, which GoSQLX uses.
const columnKindUTF16 = "utf16CodeUnits"

// SetUTF16Columns fills in the UTF-16 columns of the error and the unchecked
// statements from src, the content that was validated.
func (r *FileValidationResult) SetUTF16Columns(src []byte) {
	if p := errorPosition(r.Error); p != nil {
		c := newColumnCounter(src)
		r.ErrorColumnUTF16 = c.column(p.Line, p.Column)
	}
	c := newColumnCounter(src)
	for i := range r.Unchecked {
		u := &r.Unchecked[i]
		u.ColumnUTF16 = c.column(u.Line, u.Column)
	}
}

// columnCounter converts byte columns to UTF-16 columns. It continues from the
// previous position, so converting positions in script order is linear.
type columnCounter struct {
	src   []byte
	first int // offset of the first line's text, after a byte order mark
	off   int
	line  int // 1-based line of off
	col   int // 1-based byte column of off
	utf16 int // 1-based UTF-16 column of off
}

func newColumnCounter(src []byte) *columnCounter {
	c := &columnCounter{src: src}
	if bytes.HasPrefix(src, []byte("\ufeff")) {
		c.first = len("\ufeff") // has no columns, in the tokenizer and in SARIF
	}
	c.rewind()
	return c
}

func (c *columnCounter) rewind() {
	c.off, c.line, c.col, c.utf16 = c.first, 1, 1, 1
}

// column returns the UTF-16 column of a 1-based line and byte column, or 0 if
// src has no such position. The end of a line is a position.
func (c *columnCounter) column(line, col int) int {
	if line < 1 || col < 1 {
		return 0
	}
	if line < c.line || (line == c.line && col < c.col) {
		c.rewind()
	}
	for c.line < line {
		i := bytes.IndexByte(c.src[c.off:], '\n')
		if i < 0 {
			return 0
		}
		c.off += i + 1
		c.line, c.col, c.utf16 = c.line+1, 1, 1
	}
	for c.col < col {
		if c.off >= len(c.src) || c.src[c.off] == '\n' {
			return 0
		}
		r, size := utf8.DecodeRune(c.src[c.off:])
		c.off += size
		c.col += size
		c.utf16++
		if r > 0xFFFF {
			c.utf16++ // a surrogate pair
		}
	}
	return c.utf16
}
