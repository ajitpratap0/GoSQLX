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

package tokenizer

import (
	"unicode"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// duckDBNameRune reports whether r, which no other dialect allows in a bare
// name, may be written in a DuckDB one: any character outside ASCII is a name
// character there, symbols and emoji included (SELECT 1 AS 🦆). White space
// and the quotes that the tokenizer reads as string delimiters stay out.
func (t *Tokenizer) duckDBNameRune(r rune) bool {
	return t.dialect == keywords.DialectDuckDB && r >= utf8.RuneSelf && r != unicode.ReplacementChar &&
		!unicode.IsSpace(r) && !unicode.IsControl(r) && (!unicode.Is(unicode.Cf, r) || r == '\u200D') && !isUnicodeQuote(r) &&
		r != '\u2018' && r != '\u2019' && r != '\u00AB' && r != '\u00BB'
}

// readDuckDBTildes reads the rest of DuckDB's spelled-out LIKE operators after
// a first "~", the current byte being the second one, and returns the whole
// operator: ~~ (LIKE), ~~* (ILIKE) or ~~~ (GLOB).
func (t *Tokenizer) readDuckDBTildes() string {
	n := 1
	if i := t.pos.Index + 1; i < len(t.input) && (t.input[i] == '*' || t.input[i] == '~') {
		n = 2
	}
	op := t.src[t.pos.Index-1 : t.pos.Index+n]
	t.pos.Index += n
	t.pos.Column += n
	return op
}
