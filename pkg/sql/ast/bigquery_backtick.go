// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

func writeBigQueryBacktick(buf *bytes.Buffer, name string) {
	buf.WriteByte('`')
	for i := range len(name) {
		switch c := name[i]; c {
		case '`', '\\':
			buf.WriteByte('\\')
			buf.WriteByte(c)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		case 0:
			buf.WriteString(`\000`)
		default:
			buf.WriteByte(c)
		}
	}
	buf.WriteByte('`')
}
