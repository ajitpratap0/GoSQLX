// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import (
	"bytes"
	"strings"
)

// Write the original chunks only when they still match the literal's value.
// An AST edit may have changed that value after parsing.
func writeBigQueryLiteralChunks(buf *bytes.Buffer, value string, pieces *StringPieces) bool {
	if len(pieces.Texts) != len(pieces.BigQueryPrefixes) {
		return false
	}
	for _, text := range pieces.Texts {
		var ok bool
		if value, ok = strings.CutPrefix(value, text); !ok {
			return false
		}
	}
	if value != "" {
		return false
	}
	for i, text := range pieces.Texts {
		if i > 0 {
			buf.WriteByte(' ')
		}
		prefix := pieces.BigQueryPrefixes[i]
		extras := LiteralExtras{BackslashQuote: true, Prefix: prefix}
		if prefix == "br" {
			extras.Prefix, extras.BytesFirst = "rb", true
		}
		piece := LiteralValue{Type: "string", Value: text, extras: &extras}
		piece.writeStringSQL(buf)
	}
	return true
}
