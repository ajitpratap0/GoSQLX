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
	var with, join bool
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
		} else if c == ')' {
			if postgresAliasSyntaxPossible(sql[i+1:], join) {
				return true
			}
		} else if vendorBytes[c]&vendorFirstPostgres != 0 && (i == 0 || vendorBytes[sql[i-1]]&vendorWordByte == 0) {
			end := i + 1
			for end < len(sql) && vendorBytes[sql[end]]&vendorWordByte != 0 {
				end++
			}
			word := sql[i:end]
			switch {
			case c == '0':
				if len(word) > 2 && (word[1]|0x20 == 'o' || word[2] == '_' && word[1] > '9') {
					return true // 0o17, 0x_FF
				}
			case strings.EqualFold(word, "using"), strings.EqualFold(word, "operator"),
				strings.EqualFold(word, "interval"), strings.EqualFold(word, "collation"),
				strings.EqualFold(word, "storage"), strings.EqualFold(word, "create"), strings.EqualFold(word, "conflict"),
				strings.EqualFold(word, "explain"), strings.EqualFold(word, "alter"), strings.EqualFold(word, "merge"),
				strings.EqualFold(word, "only"):
				return true
			case strings.EqualFold(word, "select"):
				if postgresEmptyProjectionPossible(sql[end:]) {
					return true
				}
			case strings.EqualFold(word, "with"):
				with = true
			case strings.EqualFold(word, "values"):
				if with {
					return true
				}
			case strings.EqualFold(word, "join"):
				join = true
			}
			i = end - 1
		}
	}
	return false
}

func postgresEmptyProjectionPossible(rest string) bool {
	rest = strings.TrimLeft(rest, " \t\r\n")
	if rest == "" || strings.IndexByte(");/-", rest[0]) >= 0 {
		return true
	}
	word, _ := postgresNextVendorWord(rest)
	if len(word) >= 3 {
		for _, clause := range [...]string{"ALL", "FROM", "INTO", "WHERE", "GROUP", "HAVING", "WINDOW", "ORDER", "LIMIT", "OFFSET", "FETCH", "FOR", "WITH", "UNION", "EXCEPT", "INTERSECT"} {
			if strings.EqualFold(word, clause) {
				return true
			}
		}
	}
	return false
}

// postgresAliasSyntaxPossible screens typed record definitions and aliases of
// parenthesized joins. Comments and delimited names take the tree path.
func postgresAliasSyntaxPossible(rest string, join bool) bool {
	rest = strings.TrimLeft(rest, " \t\r\n")
	if rest == "" {
		return false
	}
	word, after := postgresNextVendorWord(rest)
	if strings.EqualFold(word, "as") {
		rest = strings.TrimLeft(after, " \t\r\n")
		if rest != "" && rest[0] == '(' {
			return true
		}
		word, after = postgresNextVendorWord(rest)
	}
	if rest != "" && (strings.IndexByte("\"-/", rest[0]) >= 0 || rest[0] >= 128) {
		return true
	}
	if word == "" {
		return false
	}
	if join {
		return true
	}
	after = strings.TrimLeft(after, " \t\r\n")
	return after != "" && strings.IndexByte("(-/", after[0]) >= 0
}

func postgresNextVendorWord(s string) (word, rest string) {
	i := 0
	for i < len(s) && vendorBytes[s[i]]&vendorWordByte != 0 {
		i++
	}
	return s[:i], s[i:]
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
