// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package tokenizer

import "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"

// readGeometricOperator consumes the tail of PostgreSQL's ?-, ?-|, ?||
// or ?# after '?'. A line comment following '?' still starts at '--'.
func (t *Tokenizer) readGeometricOperator(next rune) bool {
	i := t.pos.Index
	switch {
	case next == '#':
	case next == '-' && (i+1 == len(t.input) || t.input[i+1] != '-'):
		if i+1 < len(t.input) && t.input[i+1] == '|' {
			i++
		}
	case next == '|' && i+1 < len(t.input) && t.input[i+1] == '|':
		i++
	default:
		return false
	}
	t.pos.Column += i + 1 - t.pos.Index
	t.pos.Index = i + 1
	return true
}

// readLikeOperator consumes the second tilde of ~~ and any trailing
// star (~~*), or a third tilde for DuckDB's GLOB.
func (t *Tokenizer) readLikeOperator() string {
	n := 1
	if i := t.pos.Index + 1; i < len(t.input) && (t.input[i] == '*' || t.input[i] == '~' && t.dialect == keywords.DialectDuckDB) {
		n = 2
	}
	op := t.src[t.pos.Index-1 : t.pos.Index+n]
	t.pos.Index += n
	t.pos.Column += n
	return op
}
