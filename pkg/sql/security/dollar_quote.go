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

package security

import "strings"

// dollarLane is one dialect interpretation simulated by stripDollarQuotedStrings.
type dollarLane struct {
	lex                             sqlLexState
	escapes, nested, hash, brackets bool
}

// stripDollarQuotedStrings blanks (replaces with spaces, keeping line breaks and
// length) the bodies of PostgreSQL ($$ and $tag$) and
// Snowflake ($$) quotes outside strings, identifiers and comments. Ambiguous
// escapes, block nesting and bracket identifiers must permit an opener in every
// interpretation before text
// is hidden. ScanSQL has no dialect: MySQL can use $x$ as an identifier, so a
// MySQL-only payload of that shape is still stripped.
//
// The interpretations are the cross product of escapes, nesting, bracket
// identifiers, hash comments and PostgreSQL E-string-only escapes. Only the
// distinct ones are simulated (see lexModes): a dimension the input cannot
// trigger leaves every state equal to the state without it, so the AND over
// code() is the same as over the full product.
func stripDollarQuotedStrings(sql string) string {
	last := lastDollarOpener(sql)
	if last < 0 {
		return sql
	}
	var lanes [32]dollarLane
	n := 0
	for mode := range lexModes(lexDimensions(sql, dimEscapes|dimBrackets|dimHash|dimEOnly|dimNested)) {
		lanes[n] = dollarLane{
			lex:      sqlLexState{eOnly: mode&dimEOnly != 0},
			escapes:  mode&dimEscapes != 0,
			nested:   mode&dimNested != 0,
			hash:     mode&dimHash != 0,
			brackets: mode&dimBrackets != 0,
		}
		n++
	}
	active := lanes[:n]
	var out strings.Builder
	start := 0
	// pending is set while some lane still has to consume the second byte of a
	// pair (skip); otherwise a byte outside lexSensitive changes no lane.
	pending := false
	// No byte after the last possible opener can start a strip.
	for i := 0; i <= last; i++ {
		c := sql[i]
		if !pending && !lexSensitive[c] {
			continue
		}
		if c == '$' && (i == 0 || !identifierByte(sql[i-1])) && allCode(active) {
			if end := dollarTagEnd(sql, i); end != 0 {
				tag := sql[i:end]
				closeAt := strings.Index(sql[end:], tag)
				if closeAt < 0 {
					break
				}
				if start == 0 {
					out.Grow(len(sql))
				}
				out.WriteString(sql[start:end])
				writeBlank(&out, sql[end:end+closeAt])
				out.WriteString(tag)
				i = end + closeAt + len(tag) - 1
				start = i + 1
				for j := range active {
					active[j].lex = sqlLexState{eOnly: active[j].lex.eOnly}
				}
				pending = false
				continue
			}
		}
		pending = false
		for j := range active {
			l := &active[j]
			l.lex.step(sql, i, l.escapes, l.nested, l.hash, l.brackets)
			pending = pending || l.lex.skip
		}
	}
	if start == 0 {
		return sql
	}
	out.WriteString(sql[start:])
	return out.String()
}

func allCode(lanes []dollarLane) bool {
	for j := range lanes {
		if !lanes[j].lex.code() {
			return false
		}
	}
	return true
}

// lastDollarOpener returns the offset of the last '$' that could open a dollar
// quote (the opener condition stripDollarQuotedStrings uses), or -1. With none,
// the lexer can never strip anything and is skipped. It walks forward with
// IndexByte, which is vectorized; LastIndexByte is a byte loop.
func lastDollarOpener(sql string) int {
	last := -1
	for i := strings.IndexByte(sql, '$'); i >= 0; {
		if (i == 0 || !identifierByte(sql[i-1])) && dollarTagEnd(sql, i) != 0 {
			last = i
		}
		j := strings.IndexByte(sql[i+1:], '$')
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return last
}
