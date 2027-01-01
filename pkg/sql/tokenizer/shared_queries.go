// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package tokenizer

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Only a failed number can become a name. In particular, preserve valid
// exponents, base prefixes, decimal fractions and ClickHouse separators.
func (t *Tokenizer) digitName(start int) bool {
	switch t.dialect {
	case keywords.DialectBigQuery:
		i := start - 1
		for i >= 0 && strings.IndexByte(" \t\r\n", t.input[i]) >= 0 {
			i--
		}
		if i < 0 || t.input[i] != '.' {
			return false
		}
	case keywords.DialectClickHouse:
	default:
		return false
	}
	return !strings.ContainsAny(t.src[start:t.pos.Index], ".+-")
}
