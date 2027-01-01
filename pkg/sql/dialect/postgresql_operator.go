// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package dialect

const (
	postgresOperatorChar = 1 << iota
	postgresOperatorAllowsSign
)

// postgresOperatorBytes leaves out the backtick, which PostgreSQL allows in
// operator names: GoSQLX reads `name` as a delimited name in every dialect.
var postgresOperatorBytes = func() (flags [256]uint8) {
	for _, c := range "+-*/<>=" {
		flags[c] = postgresOperatorChar
	}
	for _, c := range "~!@#%^&|?" {
		flags[c] = postgresOperatorChar | postgresOperatorAllowsSign
	}
	return flags
}()

// IsPostgreSQLOperatorByte reports whether b can occur in an operator name.
func IsPostgreSQLOperatorByte(b byte) bool { return postgresOperatorBytes[b] != 0 }

// PostgreSQLOperatorLen gives the length of the operator at the start of s.
// A comment opener ends the run. Trailing signs belong to the next token
// unless a non-SQL operator character occurs somewhere in the run.
func PostgreSQLOperatorLen(s string) int {
	end, _ := PostgreSQLOperatorRun(s)
	return end
}

// PostgreSQLOperatorRun also returns the raw length before removing trailing
// signs. A tokenizer can skip rescanning those individual signs.
func PostgreSQLOperatorRun(s string) (end, raw int) {
	var flags uint8
	for end < len(s) {
		c := s[end]
		f := postgresOperatorBytes[c]
		if f == 0 || end+1 < len(s) && (c == '-' && s[end+1] == '-' || c == '/' && s[end+1] == '*') {
			break
		}
		if c == '@' && end > 0 && PostgreSQLNamedParameter(s[end:]) && s[:end] != "<" && s[:end] != "@" && s[:end] != "^" {
			break // a=@name compares with a driver parameter
		}
		flags |= f
		end++
	}
	raw = end
	if flags&postgresOperatorAllowsSign == 0 {
		for end > 1 && (s[end-1] == '+' || s[end-1] == '-') {
			end--
		}
	}
	return end, raw
}

// PostgreSQLNamedParameter reports whether s starts with @name, which drivers
// such as pgx replace with a value before PostgreSQL sees the statement.
func PostgreSQLNamedParameter(s string) bool {
	return len(s) > 1 && s[0] == '@' && (s[1] == '_' || s[1]|0x20 >= 'a' && s[1]|0x20 <= 'z' || s[1] >= 0x80)
}

// IsPostgreSQLOperatorName reports whether op is a single symbolic operator
// name. The scanner assigns => its own token for named arguments.
func IsPostgreSQLOperatorName(op string) bool {
	return op != "" && op != "=>" && PostgreSQLOperatorLen(op) == len(op)
}
