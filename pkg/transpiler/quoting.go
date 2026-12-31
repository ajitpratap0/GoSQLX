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

package transpiler

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// identifierDelimiter returns the delimiter the target dialect uses for a
// quoted identifier: backticks for BigQuery (which always reads "..." as a
// string) and for MySQL and MariaDB (which do so unless ANSI_QUOTES is set),
// brackets for SQL Server (valid whatever QUOTED_IDENTIFIER is set to), and
// ANSI double quotes for PostgreSQL, Redshift, Oracle, SQLite, Snowflake,
// ClickHouse and generic SQL.
func identifierDelimiter(d keywords.SQLDialect) rune {
	switch d {
	case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectBigQuery:
		return '`'
	case keywords.DialectSQLServer:
		return '['
	}
	return '"'
}

// requoteIdentifiers rewrites the delimiters of the quoted names in stmt to
// the target dialect's (see identifierDelimiter), so a MySQL `my col` is not
// carried into PostgreSQL output where backticks are invalid. Names the
// source wrote bare although a reader of the target dialect could not (an
// Oracle emp#, a reserved-word alias such as AS share) are not kept bare:
// they are delimited when the target needs it, so a MySQL AS share becomes
// AS "share" for Oracle, where SHARE is reserved. delims reports that the
// source may hold a delimiter, without which no type or field name is quoted.
func requoteIdentifiers(stmt ast.Statement, from, to keywords.SQLDialect, delims bool) {
	if from == to {
		return
	}
	ast.SetNameQuoteStyle(stmt, identifierDelimiter(to), false)
	if to == dOracle || to == dSnowflake {
		keepBareAliases(stmt)
	}
	if delims {
		ast.RestyleDataTypes(stmt, identifierDelimiter(to))
		if to == keywords.DialectBigQuery {
			restyleFieldNames(stmt, identifierDelimiter(to))
		}
	}
}

// keepBareAliases writes an alias that is a keyword of the parser but no
// reserved word in Oracle and Snowflake as the source did, without quotes: both
// store a bare name in upper case, so AS "key" would not be the x.key that
// refers to it.
func keepBareAliases(stmt ast.Statement) {
	ast.Inspect(stmt, func(n ast.Node) bool {
		if a, ok := n.(*ast.AliasedExpression); ok && !a.AliasQuote.Part(0) {
			switch strings.ToUpper(a.Alias) {
			case "FIRST", "KEY", "LANGUAGE", "LAST", "PARTITION", "RANGE", "RANK", "WINDOW":
				a.AliasQuote = a.AliasQuote.WithBareHash(true)
			}
		}
		return true
	})
}

// restyleFieldNames sets the delimiter of the field names selected from a
// parenthesized value or a call result, as in (s)."my field".
// SetNameQuoteStyle leaves them alone; in double quotes BigQuery would read the
// field name as a string.
func restyleFieldNames(stmt ast.Statement, style rune) {
	ast.Inspect(stmt, func(n ast.Node) bool {
		if f, ok := n.(*ast.FieldAccessExpression); ok {
			f.QuoteStyle = style
		}
		return true
	})
}

// checkBigQueryNames refuses a backtick-delimited name in out, SQL rendered for
// BigQuery, when GoSQLX cannot show that BigQuery reads it as the name it is in
// the source. It is a conservative refusal, not a list of what BigQuery can
// name; see bigQueryNameProblem for the reasons. Names BigQuery's schema rules
// may reject for other characters are written as they are, because BigQuery
// then reports the name itself. String literals and comments are skipped, so
// their text is never taken for a name.
func checkBigQueryNames(out string) error {
	if strings.IndexByte(out, '`') < 0 {
		return nil
	}
	for i := 0; i < len(out); i++ {
		switch c := out[i]; {
		case c == '\'' || c == '"':
			i = skipBigQueryString(out, i)
		case c == '#', c == '-' && strings.HasPrefix(out[i:], "--"):
			n := strings.IndexByte(out[i:], '\n')
			if n < 0 {
				return nil
			}
			i += n
		case c == '/' && strings.HasPrefix(out[i:], "/*"):
			n := strings.Index(out[i+2:], "*/")
			if n < 0 {
				return nil
			}
			i += n + 3
		case c == '`':
			start := i + 1
			for i = start; i < len(out); i++ {
				if out[i] != '`' {
					continue
				}
				if i+1 == len(out) || out[i+1] != '`' {
					break
				}
				i++ // a doubled backtick is part of the name
			}
			name := out[start:min(i, len(out))]
			if problem := bigQueryNameProblem(name); problem != "" {
				return fmt.Errorf("the quoted name %q cannot be carried over to bigquery: %s",
					strings.ReplaceAll(name, "``", "`"), problem)
			}
		}
	}
	return nil
}

// bigQueryNameProblem says why the text between two backticks may not be read by
// BigQuery as the source's name, or returns "".
//
//   - Empty: BigQuery requires at least one character.
//   - A dot: BigQuery SQL commonly has a whole table path in one pair of
//     backticks, `project.dataset.table`, so a dot that belongs to one name may
//     be read as a separator. The lexical rules do not say when, so a dotted
//     name is refused everywhere, also as a column or an alias.
//   - A backtick, backslash or control character: BigQuery names take the
//     escape sequences of string literals, so they can be spelled there, but
//     GoSQLX neither writes nor reads those escapes. It doubles a backtick and
//     leaves a backslash alone, which BigQuery reads differently.
func bigQueryNameProblem(name string) string {
	if name == "" {
		return "a name in backticks cannot be empty there"
	}
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c == '.':
			return "a dot inside backticks may separate the parts of a table path there"
		case c == '`' || c == '\\' || c < ' ':
			return fmt.Sprintf("%q may need a BigQuery escape sequence, which GoSQLX does not support in names", rune(c))
		}
	}
	return ""
}

// skipBigQueryString returns the index of the last byte of the string literal
// that opens at out[i], or len(out) when it is not closed. A backslash keeps
// the next byte inside the literal, in raw strings too.
func skipBigQueryString(out string, i int) int {
	closing := out[i : i+1]
	if triple := strings.Repeat(closing, 3); strings.HasPrefix(out[i:], triple) {
		closing = triple
	}
	for i += len(closing); i < len(out); i++ {
		if out[i] == '\\' {
			i++
		} else if strings.HasPrefix(out[i:], closing) {
			return i + len(closing) - 1
		}
	}
	return len(out)
}
