// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package tokenizer

import (
	"github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// A BigQuery quoted identifier uses the same escape sequences as a string.
// Ordinary backtick names still take the zero-copy scan path.
func (t *Tokenizer) readBigQueryBacktickSlow(start Position) (models.Token, error) {
	buf := &t.litBuf
	buf.Reset()
	var quote rune
	for t.pos.Index < len(t.input) {
		ch := t.input[t.pos.Index]
		switch ch {
		case '\\':
			if err := t.handleEscapeSequence(buf); err != nil {
				return models.Token{}, err
			}
			quote = models.QuoteBigQueryBacktick
		case '`':
			t.pos.AdvanceRune('`', 1)
			if t.pos.Index < len(t.input) && t.input[t.pos.Index] == '`' {
				// Keep the existing doubled-backtick spelling readable.
				t.pos.AdvanceRune('`', 1)
				buf.WriteByte('`')
				continue
			}
			return models.Token{Type: models.TokenTypeIdentifier, Value: buf.String(), Quote: quote}, nil
		default:
			t.pos.AdvanceRune(rune(ch), 1)
			buf.WriteByte(ch)
		}
	}
	return models.Token{}, errors.UnterminatedBacktickError(t.toSQLPosition(start), t.src)
}
