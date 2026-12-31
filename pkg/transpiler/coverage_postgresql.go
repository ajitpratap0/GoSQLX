// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// postgresVendorSyntaxNeeded screens for source forms that need a tree walk
// before any target-dialect rewrite.
func postgresVendorSyntaxNeeded(sql string) bool {
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		if dialect.IsPostgreSQLOperatorByte(c) {
			// Skip a one-byte spelling already covered by the ordinary
			// operator rewrites. Runs can introduce a new custom operator.
			if strings.IndexByte("@!#?~|&`", c) >= 0 || i+1 < len(sql) && dialect.IsPostgreSQLOperatorByte(sql[i+1]) {
				n, raw := dialect.PostgreSQLOperatorRun(sql[i:])
				if n > 0 && (postgresNewOperator(sql[i:i+n]) || postgresPrefixCandidate(sql[i:i+n])) {
					return true
				}
				if raw > 1 {
					i += raw - 1
				}
			}
		} else if (c|0x20 == 'u' || c|0x20 == 'o') && (i == 0 || vendorBytes[sql[i-1]]&vendorWordByte == 0) {
			end := i + 1
			for end < len(sql) && vendorBytes[sql[end]]&vendorWordByte != 0 {
				end++
			}
			if strings.EqualFold(sql[i:end], "using") || strings.EqualFold(sql[i:end], "operator") {
				return true
			}
		}
	}
	return false
}

func postgresNewOperator(op string) bool {
	switch op {
	case "+", "-", "*", "/", "%", "^", "=", "<", ">", "<=", ">=", "<>", "!=", "=>",
		"|", "||", "&", "&&", "<<", ">>", "<=>", "@@", "#", "?",
		"->", "->>", "#>", "#>>", "#-", "@>", "<@", "?|", "?&",
		"~", "~*", "!~", "!~*", "<->", "<#>", "@?", "!~~", "!~~*", "<<=", ">>=", "|/", "||/", "!!":
		return false
	}
	return dialect.IsPostgreSQLOperatorName(op)
}

func postgresPrefixCandidate(op string) bool {
	switch op {
	case "@@", "#", "?", "&&", "|", "&", "||", "~*", "!~", "!~*", "<<", ">>", "<=>",
		"->", "->>", "#>", "#>>", "#-", "@>", "<@", "?|", "?&", "<->", "<#>", "@?", "!~~", "!~~*", "<<=", ">>=":
		return true
	}
	return false
}
