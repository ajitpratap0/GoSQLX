// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package namequote is the single quoting predicate for parser rendering and
// fingerprint normal form version 2 rule N3.
package namequote

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// Fold returns how the dialect matches the case of unquoted identifiers.
// Generic SQL folds to lower case like PostgreSQL.
func Fold(d keywords.SQLDialect) ast.IdentifierCaseFolding {
	switch d {
	case keywords.DialectOracle, keywords.DialectSnowflake:
		return ast.FoldUpper
	case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectSQLServer,
		keywords.DialectSQLite, keywords.DialectClickHouse, keywords.DialectBigQuery:
		return ast.FoldNone
	}
	return ast.FoldLower
}

// MustStayQuotedForEngine reports whether a delimited name must retain its
// delimiters to stay valid and keep its meaning in the engine of dialect d:
// MustStayQuoted, plus the words the engine itself reserves (IsEngineReserved).
// Formatters use it. Fingerprints must not (see MustStayQuoted).
func MustStayQuotedForEngine(name string, d keywords.SQLDialect) bool {
	if MustStayQuoted(name, d) || IsEngineReserved(name, d) {
		return true
	}
	switch d {
	case keywords.DialectClickHouse:
		// ClickHouse bare identifiers match [a-zA-Z_][0-9a-zA-Z_]*.
		for i := 0; i < len(name); i++ {
			if name[i] >= 0x80 || name[i] == '$' {
				return true
			}
		}
	case keywords.DialectPostgreSQL:
		// PostgreSQL's col_name_keyword words are valid column names but
		// cannot start an ordinary function call. Some introduce special
		// SQL expressions. Upper case already needs quoting for FoldLower.
		switch name {
		case "between", "bigint", "bit", "boolean", "char", "character", "coalesce", "dec", "decimal", "exists", "extract", "float", "greatest", "grouping",
			"inout", "int", "integer", "interval", "json", "json_array", "json_arrayagg", "json_exists", "json_object", "json_objectagg", "json_query", "json_scalar", "json_serialize", "json_table", "json_value",
			"least", "national", "nchar", "none", "normalize", "nullif", "numeric", "out", "overlay", "position", "precision", "real", "row", "setof", "smallint", "substring", "time", "timestamp",
			"treat", "trim", "values", "varchar", "xmlattributes", "xmlconcat", "xmlelement", "xmlexists", "xmlforest", "xmlnamespaces", "xmlparse", "xmlpi", "xmlroot", "xmlserialize", "xmltable":
			return true
		}
	}
	return false
}

// MustStayQuoted reports whether a delimited name must retain its delimiters.
// This is the rule fingerprints were stored with: it does not change between
// releases, so it must not learn about new words (use MustStayQuotedForEngine
// for formatting).
func MustStayQuoted(name string, d keywords.SQLDialect) bool {
	// TOP is a dialect keyword, absent from the tokenizer's global keyword map.
	return (isTOP(name) && dialect.Parse(string(d)) == dialect.SQLServer) ||
		ast.DelimitedNameMustStayQuoted(name, Fold(d)) || tokenizer.IsKeyword(name) ||
		isContextualKeywordName(name)
}

// contextualKeywordNames lists, in upper case, words the tokenizer reads as
// plain identifiers but that the databases (or the parser, in context) treat
// as niladic functions, pseudo-columns or operators when written bare:
// "user" is a column, user is the current user; "PRIOR" is a column, PRIOR
// in CONNECT BY is the operator. A delimited name equal to one of them keeps
// its delimiters.
var contextualKeywordNames = map[string]bool{
	"PRIOR": true, "CONNECT_BY_ROOT": true,
	"USER": true, "CURRENT_USER": true, "SESSION_USER": true, "SYSTEM_USER": true,
	"CURRENT_ROLE": true, "CURRENT_CATALOG": true, "CURRENT_SCHEMA": true,
	"CURRENT_DATE": true, "CURRENT_TIME": true, "CURRENT_TIMESTAMP": true,
	"LOCALTIME": true, "LOCALTIMESTAMP": true,
	"SYSDATE": true, "SYSTIMESTAMP": true, "ROWNUM": true, "ROWID": true, "LEVEL": true,
}

// maxContextualKeywordLen is the length of the longest
// contextualKeywordNames word.
const maxContextualKeywordLen = len("CURRENT_TIMESTAMP")

// isContextualKeywordName reports whether name is in contextualKeywordNames,
// ignoring ASCII case, without allocating.
func isContextualKeywordName(name string) bool {
	if len(name) < 4 || len(name) > maxContextualKeywordLen {
		return false
	}
	var up [maxContextualKeywordLen]byte
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		up[i] = c
	}
	return contextualKeywordNames[string(up[:len(name)])]
}

// isTOP compares ASCII case-insensitively. No non-ASCII rune upper-cases to
// T, O or P: unicode.ToUpper maps only U+0131 to I and U+017F to S into ASCII,
// so this is identical to the parser's Unicode comparison for this word.
func isTOP(s string) bool {
	return len(s) == 3 && (s[0] == 'T' || s[0] == 't') &&
		(s[1] == 'O' || s[1] == 'o') && (s[2] == 'P' || s[2] == 'p')
}

// TableAliasNeedsAS reports whether an implicit alias can instead start a
// clause or join. The parser records this decision for SQL(), and the
// formatter makes it again when switching to the target dialect.
func TableAliasNeedsAS(name string, d keywords.SQLDialect) bool {
	if len(name) < 3 {
		return false
	}
	if len(name) == 6 && strings.EqualFold(name, "WINDOW") {
		return true
	}
	switch d {
	case keywords.DialectClickHouse:
		return IsEngineReserved(name, d)
	case keywords.DialectSQLServer:
		return strings.EqualFold(name, "START") || strings.EqualFold(name, "CONNECT") || IsEngineReserved(name, d)
	case keywords.DialectDuckDB:
		return strings.EqualFold(name, "TABLESAMPLE") || strings.EqualFold(name, "ASOF") || strings.EqualFold(name, "POSITIONAL") || strings.EqualFold(name, "SEMI") || strings.EqualFold(name, "ANTI")
	case keywords.DialectBigQuery:
		return strings.EqualFold(name, "MATCH_RECOGNIZE")
	case keywords.DialectRedshift:
		return strings.EqualFold(name, "MINUS")
	case keywords.DialectOracle:
		return strings.EqualFold(name, "MINUS") || strings.EqualFold(name, "MATCH_RECOGNIZE")
	case keywords.DialectSnowflake:
		return strings.EqualFold(name, "MINUS") || strings.EqualFold(name, "MATCH_RECOGNIZE") || strings.EqualFold(name, "ASOF") || strings.EqualFold(name, "MATCH_CONDITION") || strings.EqualFold(name, "START") || strings.EqualFold(name, "CONNECT")
	case keywords.DialectMySQL, keywords.DialectMariaDB:
		return strings.EqualFold(name, "STRAIGHT_JOIN") || strings.EqualFold(name, "LOCK") || strings.EqualFold(name, "PROCEDURE") ||
			d == keywords.DialectMariaDB && (strings.EqualFold(name, "START") || strings.EqualFold(name, "CONNECT"))
	}
	return false
}
