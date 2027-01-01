// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// CharacterSetType is the CHAR[(width)] CHARACTER SET or CHARSET type in a
// MySQL/MariaDB CONVERT call.
type CharacterSetType struct {
	Width   string
	Keyword string
	Charset *Identifier
}

func (c *CharacterSetType) expressionNode()     {}
func (c CharacterSetType) TokenLiteral() string { return "CHAR" }
func (c CharacterSetType) Children() []Node {
	if c.Charset != nil {
		return []Node{c.Charset}
	}
	return nil
}

func (c *CharacterSetType) SQL() string {
	buf := getBuf()
	defer putBuf(buf)
	c.writeSQL(buf)
	return buf.String()
}

func (c *CharacterSetType) writeSQL(buf *bytes.Buffer) {
	buf.WriteString("CHAR")
	if isDigits(c.Width) {
		buf.WriteByte('(')
		buf.WriteString(c.Width)
		buf.WriteByte(')')
	}
	if c.Charset != nil && (c.Keyword == "CHARACTER SET" || c.Keyword == "CHARSET") {
		buf.WriteByte(' ')
		buf.WriteString(c.Keyword)
		buf.WriteByte(' ')
		writeExpr(buf, c.Charset)
	}
}
