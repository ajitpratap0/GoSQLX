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
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// checkVendorSyntax runs on the source tree. Some of these forms would look
// like ordinary identifiers or calls after rewriting. Check them even for a
// target without a hazard table (notably BigQuery and Redshift).
func checkVendorSyntax(stmt ast.Statement, from, to keywords.SQLDialect) error {
	// The pooled hazard walk also covers nodes inside DDL without allocating
	// the child slices returned by their Children methods.
	w := hazardWalk{from: from, to: to, vendorOnly: true}
	w.run(reflect.ValueOf(stmt))
	return allFound(w.found)
}

// vendorSyntaxNeeded reports whether checkVendorSyntax can find something in a
// statement of sql: the source holds a word of vendorWord, or punctuation of
// vendorMark, that one of the forms is written with. A false positive only
// costs a walk. A new form needs its word or punctuation here.
func vendorSyntaxNeeded(sql string, from, to keywords.SQLDialect) bool {
	if from == to {
		return false
	}
	mask := vendorSourceBits(from)
	if mask == 0 {
		return false
	}
	switch from {
	case dMySQL, dMariaDB:
		if mysqlMariaDBSyntaxNeeded(sql, to) {
			return true
		}
	}
	mask |= vendorAnyByte
	for i := 0; i < len(sql); {
		k := vendorBytes[sql[i]]
		if k&mask == 0 {
			i++
			continue
		}
		if k&vendorWordByte == 0 {
			if k&vendorAnyByte != 0 || vendorMark(sql, i, from, to) {
				return true
			}
			i++
			continue
		}
		if i > 0 && vendorBytes[sql[i-1]]&vendorWordByte != 0 {
			i++ // inside a word
			continue
		}
		end := i + 1
		for end < len(sql) && vendorBytes[sql[end]]&vendorWordByte != 0 {
			end++
		}
		if vendorWord(sql[i:end], from) && vendorWordFits(sql, i, end, from) {
			return true
		}
		i = end
	}
	return false
}

// The flags of vendorBytes. Each source dialect has one flag for the first
// letters of its words in vendorWord and one for its bytes in vendorMark.
const (
	vendorWordByte uint32 = 1 << iota
	vendorAnyByte         // not ASCII: it may fold to a letter
	vendorBigQueryBytes
	vendorClickHouseBytes
	vendorMySQLBytes
	vendorPostgresBytes
	vendorOracleBytes
	vendorSnowflakeBytes
	vendorSQLServerBytes
	vendorSQLiteBytes
	vendorRedshiftBytes
	vendorDuckDBBytes
	vendorFirstPostgres // starts a word of postgresVendorSyntaxNeeded
	vendorFirstMySQL    // starts a word of mysqlMariaDBSyntaxNeeded
)

func vendorSourceBits(from keywords.SQLDialect) uint32 {
	switch from {
	case dBigQuery:
		return vendorBigQueryBytes
	case dClickHouse:
		return vendorClickHouseBytes
	case dMySQL, dMariaDB:
		return vendorMySQLBytes
	case dPostgres:
		return vendorPostgresBytes
	case dOracle:
		return vendorOracleBytes
	case dSnowflake:
		return vendorSnowflakeBytes
	case dSQLServer:
		return vendorSQLServerBytes
	case dSQLite:
		return vendorSQLiteBytes
	case dRedshift:
		return vendorRedshiftBytes
	case keywords.DialectDuckDB:
		return vendorDuckDBBytes
	}
	return 0
}

// vendorBytes holds the flags of every byte, so that vendorSyntaxNeeded reads
// ordinary text with one table load per byte.
var vendorBytes = func() (t [256]uint32) {
	mark := func(letters string, flags uint32) {
		for _, c := range []byte(letters) {
			t[c] |= flags
			if c >= 'a' && c <= 'z' {
				t[c-'a'+'A'] |= flags
			}
		}
	}
	mark("0123456789abcdefghijklmnopqrstuvwxyz_", vendorWordByte)
	mark("abcdefimoprsuvw"+"'\"\\(]", vendorBigQueryBytes)
	mark("0123456789acdefgimnoprstvw"+"():^@|,[].?", vendorClickHouseBytes)
	mark("cijns"+"{(", vendorMySQLBytes)
	mark("djx"+"~?(]", vendorPostgresBytes)
	mark("abcdfgijmnoprstuvxy"+"(", vendorOracleBytes)
	mark("acefilmnprstu"+"!{@$(]", vendorSnowflakeBytes)
	mark("cfghijmnopqrstuwx"+"{@+-*/%&^|", vendorSQLServerBytes)
	mark("clos"+"(", vendorSQLiteBytes)
	mark("aimu"+"(]", vendorRedshiftBytes)
	mark("av", vendorDuckDBBytes)
	mark("0ujoswvciema", vendorFirstPostgres)
	mark("acdefiklnorstuv", vendorFirstMySQL)
	for c := utf8.RuneSelf; c < len(t); c++ {
		t[c] = vendorAnyByte
	}
	return t
}()

// vendorWord reports whether word belongs to a form of the source dialect that
// checkVendorSyntax names. The first letters of the words are in vendorBytes.
func vendorWord(word string, from keywords.SQLDialect) bool {
	switch from {
	case dClickHouse:
		if word[0] <= '9' {
			return strings.IndexByte(word, '_') > 0 || len(word) >= 2 && word[0] == '0' && word[1]|0x20 == 'x'
		}
		switch len(word) {
		case 2:
			return strings.EqualFold(word, "as")
		case 3:
			return anyFold(word, "nan", "inf", "all")
		case 4:
			// DESC is mostly a sort order: the caller looks at the statement.
			return anyFold(word, "view", "from", "with", "ties", "drop")
		case 5:
			return anyFold(word, "apply", "paste", "clone", "array", "alter", "merge")
		case 6:
			return anyFold(word, "engine", "global", "except", "insert", "infile", "totals", "offset", "values", "create")
		case 7:
			return anyFold(word, "replace", "explain", "cluster", "execute")
		case 8:
			return anyFold(word, "parallel", "describe", "settings", "interval")
		case 9:
			return anyFold(word, "staleness", "partition")
		}
	case dBigQuery:
		switch len(word) {
		case 3:
			return strings.EqualFold(word, "end")
		case 4:
			return anyFold(word, "week", "with", "view", "copy")
		case 5:
			return anyFold(word, "range", "clone", "index", "model", "pivot", "begin")
		case 6:
			return anyFold(word, "unnest", "undrop", "offset", "values", "struct")
		case 7:
			return anyFold(word, "collate", "declare")
		case 8:
			return anyFold(word, "interval", "enforced", "function", "policies")
		case 9:
			return anyFold(word, "procedure", "array_agg", "any_value")
		case 10:
			return strings.EqualFold(word, "string_agg")
		case 16:
			return strings.EqualFold(word, "array_concat_agg")
		}
	case dMySQL, dMariaDB:
		switch len(word) {
		case 4:
			return strings.EqualFold(word, "srid")
		case 7:
			return strings.EqualFold(word, "convert")
		case 9:
			return strings.EqualFold(word, "nth_value")
		}
		return jsonXMLWord(word)
	case dPostgres:
		return strings.EqualFold(word, "document") || jsonXMLWord(word)
	case dOracle:
		switch len(word) {
		case 3:
			return anyFold(word, "day", "top")
		case 4:
			return anyFold(word, "year", "over") || jsonXMLWord(word)
		case 5:
			return anyFold(word, "store", "table", "using", "pivot")
		case 6:
			return anyFold(word, "global", "insert", "modify", "nosort", "rename")
		case 7:
			return anyFold(word, "compute", "pctfree", "storage", "unpivot") || jsonXMLWord(word)
		case 8:
			return anyFold(word, "advanced", "compress", "inmemory", "initrans", "maxtrans", "parallel", "unusable") || jsonXMLWord(word)
		case 9:
			return anyFold(word, "automatic", "flashback", "nth_value", "partition", "returning")
		case 10:
			return anyFold(word, "blockchain", "conversion") || jsonXMLWord(word)
		case 11:
			return strings.EqualFold(word, "annotations") || jsonXMLWord(word)
		case 12:
			return strings.EqualFold(word, "subpartition") || jsonXMLWord(word)
		}
		return jsonXMLWord(word)
	case dSnowflake:
		switch len(word) {
		case 2:
			return strings.EqualFold(word, "if")
		case 4:
			return anyFold(word, "copy", "show", "like")
		case 5:
			return anyFold(word, "table", "ilike", "pivot")
		case 6:
			return anyFold(word, "escape", "fields", "rename")
		case 7:
			return anyFold(word, "changes", "foreign", "exclude", "unpivot")
		case 8:
			return anyFold(word, "identity", "semantic")
		case 9:
			return strings.EqualFold(word, "nth_value")
		case 10:
			return strings.EqualFold(word, "identifier")
		case 12:
			return strings.EqualFold(word, "materialized")
		case 13:
			return strings.EqualFold(word, "autoincrement")
		}
	case dSQLServer:
		switch len(word) {
		case 4:
			return anyFold(word, "copy", "with", "hash", "into")
		case 5:
			return anyFold(word, "timer", "match", "nodes", "index", "check", "xlock")
		case 6:
			return anyFold(word, "unique", "sparse", "masked", "output", "nolock", "nowait")
		case 7:
			return anyFold(word, "predict", "primary", "nocheck", "updlock", "rowlock", "paglock", "tablock")
		case 8:
			return anyFold(word, "snapshot", "holdlock", "tablockx", "readpast", "noexpand", "openjson")
		case 9:
			return anyFold(word, "clustered", "generated", "forceseek", "forcescan")
		case 10:
			return anyFold(word, "rowguidcol", "filestream", "column_set", "connection", "openrowset") || jsonXMLWord(word)
		case 12:
			return anyFold(word, "nonclustered", "serializable") || jsonXMLWord(word)
		case 13:
			return strings.EqualFold(word, "readcommitted") || jsonXMLWord(word)
		case 14:
			return strings.EqualFold(word, "repeatableread") || jsonXMLWord(word)
		case 15:
			return strings.EqualFold(word, "readuncommitted")
		case 17:
			return strings.EqualFold(word, "readcommittedlock")
		}
		return jsonXMLWord(word)
	case dSQLite:
		switch len(word) {
		case 4:
			return anyFold(word, "some", "over", "like")
		case 7:
			return strings.EqualFold(word, "collate")
		case 8:
			return strings.EqualFold(word, "conflict")
		}
	case dRedshift:
		switch len(word) {
		case 5:
			return anyFold(word, "alter", "array", "model")
		case 7:
			return strings.EqualFold(word, "unpivot")
		case 8:
			return strings.EqualFold(word, "iam_role")
		}
	case keywords.DialectDuckDB:
		return len(word) == 3 && strings.EqualFold(word, "all") || len(word) == 4 && strings.EqualFold(word, "view")
	}
	return false
}

// jsonXMLWord reports whether word is a function of jsonXMLSyntax.
func jsonXMLWord(word string) bool {
	switch len(word) {
	case 4:
		return strings.EqualFold(word, "json")
	case 5:
		return strings.EqualFold(word, "xmlpi")
	case 7:
		return strings.EqualFold(word, "xmlroot")
	case 8:
		return strings.EqualFold(word, "xmlparse")
	case 10:
		return anyFold(word, "json_table", "json_query", "json_value", "json_array")
	case 11:
		return anyFold(word, "json_scalar", "json_exists", "json_object")
	case 12:
		return strings.EqualFold(word, "xmlserialize")
	case 13:
		return strings.EqualFold(word, "json_arrayagg")
	case 14:
		return anyFold(word, "json_serialize", "json_objectagg")
	case 19:
		return strings.EqualFold(word, "validate_conversion")
	}
	return false
}

func anyFold(word string, list ...string) bool {
	for _, s := range list {
		if len(s) == len(word) && word[0]|0x20 == s[0] && strings.EqualFold(word, s) {
			return true
		}
	}
	return false
}

// vendorWordFits looks around the word sql[i:end] to tell the uses of a common
// word that need the check from its ordinary ones. A comment can hide the next
// token; those cases are left to the tree walk.
func vendorWordFits(sql string, i, end int, from keywords.SQLDialect) bool {
	word := sql[i:end]
	switch len(word) {
	case 2:
		return from != dClickHouse || clickHouseNestedAliasCandidate(sql[:i])
	case 3:
		switch {
		case strings.EqualFold(word, "end"):
			// The END of a script block follows a statement; the END of a CASE
			// expression does not.
			return strings.IndexByte(sql[:i], ';') >= 0
		case strings.EqualFold(word, "all"):
			prev, sure := vendorPrevWord(sql, i)
			if from == keywords.DialectDuckDB {
				return !sure || strings.EqualFold(prev, "by")
			}
			return !sure || !anyFold(prev+" ", "union ", "by ")
		case strings.EqualFold(word, "top"):
			return !vendorNext(sql, end, "0123456789(")
		}
	case 4:
		switch word[0] | 0x20 {
		case 'f':
			return from != dClickHouse || clickHouseFromStartsQuery(sql[:i])
		case 'o':
			return !vendorNextIsParen(sql, end) // OVER (...)
		case 'l':
			return vendorNext(sql, end, "(")
		case 'j':
			return vendorNext(sql, end, "(")
		}
	case 5:
		if strings.EqualFold(word, "array") && from == dRedshift || strings.EqualFold(word, "ilike") ||
			strings.EqualFold(word, "table") && from == dSnowflake {
			return vendorNext(sql, end, "(")
		}
	case 6:
		switch {
		case strings.EqualFold(word, "offset"):
			return !vendorNextIsParen(sql, end) && !vendorNextIn(sql, end, "0123456789@?:{")
		case strings.EqualFold(word, "values"):
			return !vendorNextIsParen(sql, end)
		}
	case 7:
		if strings.EqualFold(word, "replace") {
			prev := strings.TrimRight(sql[:i], " \t\r\n\f\v")
			return prev == "" || strings.IndexByte("*)/", prev[len(prev)-1]) >= 0 || strings.Contains(prev, "--")
		}
	case 8:
		if from == dClickHouse && strings.EqualFold(word, "interval") {
			return !vendorNextIsParen(sql, end) && !vendorNextIn(sql, end, "0123456789'")
		}
	case 9:
		if from == dClickHouse && strings.EqualFold(word, "partition") {
			return !hasPrefixFold(strings.TrimLeft(sql[end:], " \t\r\n\f\v"), "by")
		}
	}
	if from == dOracle {
		return oracleCoverageWordContext(word, sql[:i], sql[end:])
	}
	if jsonXMLWord(word) {
		return vendorNext(sql, end, "(")
	}
	return true
}

// vendorMark reports whether the punctuation at sql[i] belongs to a form that
// checkVendorSyntax names. Its bytes are in vendorBytes.
func vendorMark(sql string, i int, from, to keywords.SQLDialect) bool {
	next := byte(0)
	if i+1 < len(sql) {
		next = sql[i+1]
	}
	switch c := sql[i]; c {
	case '(':
		if from == dClickHouse && clickHouseEmptyListSuffix(sql[i+1:]) {
			return true
		}
		return sharedParenNeeded(sql, i, dialect.Dialect(from), dialect.Dialect(to))
	case ']':
		f, t := dialect.Dialect(from), dialect.Dialect(to)
		return f.SubscriptField() && !t.SubscriptField() && vendorNext(sql, i+1, ".")
	case '{':
		return from == dSnowflake || !dialect.Dialect(to).ODBCEscapes()
	case '\'', '"':
		return bigQueryLiteralChunkFollows(sql[i+1:])
	case '\\', '?':
		return true
	case '~':
		return next == '~'
	case ')':
		// A ClickHouse parametric call has a second argument list.
		return vendorNext(sql, i+1, "(")
	case ',', '[':
		return clickHouseEmptyListSuffix(sql[i+1:])
	case ':':
		return i > 0 && sql[i-1] == '.'
	case '.':
		return next >= '0' && next <= '9' && !vendorDecimalPoint(sql, i)
	case '$':
		// Snowflake $1.name
		j := i + 1
		for j < len(sql) && sql[j] >= '0' && sql[j] <= '9' {
			j++
		}
		return j > i+1 && vendorNext(sql, j, ".")
	case '!':
		return next != '='
	case '@':
		switch from {
		case dSnowflake:
			return true
		case dClickHouse:
			return i > 0 && sql[i-1] == '.'
		}
		// T-SQL SELECT @x = expr
		j := i + 1
		for j < len(sql) && vendorBytes[sql[j]]&(vendorWordByte|vendorAnyByte) != 0 {
			j++
		}
		return vendorNext(sql, j, "=")
	case '|', '^', '+', '-', '*', '/', '%', '&':
		if from == dClickHouse {
			return c == '|' && next == '>' || c == '^' && i > 0 && sql[i-1] == '.'
		}
		return next == '='
	}
	return false
}

// vendorDecimalPoint reports whether the period at sql[i], before a digit, is
// part of a number and not a ClickHouse tuple field (t.1).
func vendorDecimalPoint(sql string, i int) bool {
	j := i
	for j > 0 && vendorBytes[sql[j-1]]&vendorWordByte != 0 {
		j--
	}
	if j < i {
		return sql[j] >= '0' && sql[j] <= '9'
	}
	return i == 0 || strings.IndexByte(")]`\"'} \t\r\n", sql[i-1]) < 0
}

// vendorNext reports whether the next token of sql after end starts with a
// byte of set, or cannot be told because of a comment or a non-ASCII space.
func vendorNext(sql string, end int, set string) bool {
	for end < len(sql) && (sql[end] == ' ' || sql[end] >= '\t' && sql[end] <= '\r') {
		end++
	}
	if end == len(sql) {
		return false
	}
	c := sql[end]
	return strings.IndexByte(set, c) >= 0 || c >= utf8.RuneSelf || c == '#' ||
		end+1 < len(sql) && (c == '/' && sql[end+1] == '*' || c == '-' && sql[end+1] == '-')
}

func vendorNextIn(sql string, end int, set string) bool {
	rest := strings.TrimLeft(sql[end:], " \t\r\n\f\v")
	return rest != "" && strings.IndexByte(set, rest[0]) >= 0
}

func vendorNextIsParen(sql string, end int) bool { return vendorNextIn(sql, end, "(") }

// vendorPrevWord returns the word before sql[i]. sure is false where a comment
// may stand in between.
func vendorPrevWord(sql string, i int) (word string, sure bool) {
	end := i
	line := false
	for end > 0 && (sql[end-1] == ' ' || sql[end-1] >= '\t' && sql[end-1] <= '\r') {
		end--
		line = line || sql[end] == '\n'
	}
	if end > 0 && (sql[end-1] == '/' || sql[end-1] >= utf8.RuneSelf) ||
		line && (strings.Contains(sql[:end], "--") || strings.IndexByte(sql[:end], '#') >= 0) {
		return "", false
	}
	start := end
	for start > 0 && vendorBytes[sql[start-1]]&vendorWordByte != 0 {
		start--
	}
	return sql[start:end], true
}

// sharedParenNeeded screens the parenthesis at sql[i] for the forms of
// sharedQuerySyntax: a parenthesized join with an alias, EXISTS ((query)),
// ARRAY((query)), and the ClickHouse functions and, or, not, xor and array.
func sharedParenNeeded(sql string, i int, from, to dialect.Dialect) bool {
	alias := from.JoinAlias() && !to.JoinAlias()
	wrap := from.WrappedExists() && !to.WrappedExists() || from.WrappedArrayQuery() && !to.WrappedArrayQuery()
	if !alias && !wrap && from != dialect.ClickHouse {
		return false
	}
	word, sure := vendorPrevWord(sql, i)
	if !sure {
		return true
	}
	if wrap && (strings.EqualFold(word, "exists") || strings.EqualFold(word, "array")) && vendorNext(sql, i+1, "(") {
		return true
	}
	if from == dialect.ClickHouse && clickHouseCallBefore(sql[:i-vendorSpaceBefore(sql, i)]) {
		return true
	}
	if !alias {
		return false
	}
	if word == "" {
		prev := strings.TrimRight(sql[:i], " \t\r\n\f\v")
		if prev == "" || prev[len(prev)-1] != ',' {
			return false
		}
	} else if !anyFold(word, "from", "join", "using", "update", "lateral") {
		return false
	}
	next := strings.TrimLeft(sql[i+1:], " \t\r\n\f\v")
	if strings.EqualFold(word, "using") {
		// JOIN ... USING (a, b) is a list of columns.
		if end := strings.IndexByte(next, ')'); end >= 0 {
			next = next[:end]
		}
		return containsFold(next, "join") || strings.ContainsAny(next, "-/(")
	}
	// A derived table is not a join group.
	return !hasPrefixFold(next, "select") && !hasPrefixFold(next, "values") && !hasPrefixFold(next, "with ")
}

func vendorSpaceBefore(sql string, i int) int {
	return i - len(strings.TrimRight(sql[:i], " \t\r\n\f\v"))
}

// oracleCoverageWordContext distinguishes the new uses of common words
// from ordinary Oracle statements. A comment can hide the next token;
// leave those cases to the tree walk.
func oracleCoverageWordContext(word, before, after string) bool {
	const whitespace = " \t\r\n\f\v"
	after = strings.TrimLeft(after, whitespace)
	commentOrUnicode := len(after) > 0 && (after[0] == '/' || after[0] == '-' || after[0] >= utf8.RuneSelf)
	switch {
	case strings.EqualFold(word, "TABLE"):
		return commentOrUnicode || strings.HasPrefix(after, "(")
	case strings.EqualFold(word, "PARTITION"), strings.EqualFold(word, "SUBPARTITION"):
		return commentOrUnicode || strings.HasPrefix(after, "(") || hasPrefixFold(after, "for")
	case strings.EqualFold(word, "GLOBAL"):
		return commentOrUnicode || hasPrefixFold(after, "partition")
	case strings.EqualFold(word, "USING"):
		return commentOrUnicode || hasPrefixFold(after, "index")
	case strings.EqualFold(word, "INSERT"):
		// A qualified MERGE INSERT column contributes a period between
		// this opening parenthesis and the list's closing parenthesis.
		if commentOrUnicode {
			return true
		}
		if !strings.HasPrefix(after, "(") {
			return false
		}
		end := strings.IndexByte(after, ')')
		if end < 0 {
			return true
		}
		// Delimited names and comments can contain a closing parenthesis.
		return strings.ContainsAny(after[:end], `."/-`)
	case strings.EqualFold(word, "DAY"), strings.EqualFold(word, "YEAR"):
		before = strings.TrimRight(before, whitespace)
		if len(before) == 0 {
			return false
		}
		last := before[len(before)-1]
		return last == ')' || last >= utf8.RuneSelf || strings.Contains(before, "--") || strings.Contains(before, "/*")
	default:
		return true
	}
}

func clickHouseCallBefore(s string) bool {
	i := len(s)
	for i > 0 && vendorBytes[s[i-1]]&vendorWordByte != 0 {
		i--
	}
	word := s[i:]
	switch len(word) {
	case 2:
		if !strings.EqualFold(word, "OR") {
			return false
		}
	case 3:
		if strings.EqualFold(word, "NOT") || strings.EqualFold(word, "XOR") {
			return true
		}
		if !strings.EqualFold(word, "AND") {
			return false
		}
	case 5:
		return strings.EqualFold(word, "ARRAY")
	default:
		return false
	}
	// A right parenthesis followed by AND or OR ends the left operand.
	return !strings.HasSuffix(strings.TrimRight(s[:i], " "), ")")
}

// A chunk must follow a quote with whitespace or a comment in between.
func bigQueryLiteralChunkFollows(tail string) bool {
	i := 0
	for i < len(tail) && tail[i] <= ' ' {
		i++
	}
	if i == len(tail) {
		return false
	}
	tail = tail[i:]
	if strings.HasPrefix(tail, "/*") || strings.HasPrefix(tail, "--") || tail[0] == '#' {
		return true
	}
	if i == 0 {
		return false
	}
	if tail[0] == '\'' || tail[0] == '"' {
		return true
	}
	for n := 0; n < 2 && n+1 < len(tail); n++ {
		if c := tail[n] | 0x20; c != 'b' && c != 'r' {
			return false
		}
		if tail[n+1] == '\'' || tail[n+1] == '"' {
			return true
		}
	}
	return false
}

// checkVendorNode names the first form of the source dialect that the node at v
// holds and the target cannot take as written.
func (w *hazardWalk) checkVendorNode(engine engineNode, v reflect.Value, pos models.Location) {
	if w.from == dSQLServer {
		if name := sqlServerSyntax(engine, v); name != "" {
			w.found = append(w.found, &UnsupportedConstructError{Construct: name, Target: w.to, Pos: pos})
			return
		}
	}
	if !v.CanAddr() {
		return
	}
	n, ok := v.Addr().Interface().(ast.Node)
	if !ok {
		return
	}
	name := sharedQuerySyntax(n, dialect.Dialect(w.from), dialect.Dialect(w.to))
	if name == "" {
		name = w.vendorSyntaxName(n)
	}
	if name != "" {
		// The reflection walk only reads direct Pos fields, not embedded StmtSpan.
		switch s := n.(type) {
		case *ast.CreateRoutineStatement:
			pos = s.Pos
		case *ast.DeclareStatement:
			pos = s.Pos
		case *ast.ProcedureStatement:
			pos = s.Pos
		}
		w.found = append(w.found, &UnsupportedConstructError{Construct: name, Target: w.to, Pos: pos, Hint: vendorHint(name)})
		return
	}
	switch w.from {
	case dPostgres, dOracle, dSQLServer, dMySQL:
		if name = jsonXMLSyntax(n, w.from, w.to); name != "" {
			w.found = append(w.found, &UnsupportedConstructError{Construct: name, Target: w.to, Pos: pos,
				Reason: "the " + name + " syntax has no equivalent in " + string(w.to),
				Hint:   "rewrite " + name + " explicitly for " + string(w.to)})
		}
	}
}

// vendorHint returns what to write instead of a form that checkVendorSyntax
// names, where there is a general answer.
func vendorHint(name string) string {
	switch name {
	case "FROM ONLY", "UPDATE ONLY", "DELETE FROM ONLY", "TRUNCATE ONLY":
		return "drop ONLY if the table has no inheritance children"
	case "table function record column definitions":
		return "project each result column with an explicit cast"
	case "BigQuery STRING_AGG aggregate LIMIT", "BigQuery ARRAY_AGG aggregate LIMIT", "BigQuery ARRAY_CONCAT_AGG aggregate LIMIT":
		return "limit the rows in a subquery before aggregating"
	case "index column prefix length":
		return "index the whole column or a computed column"
	case "ALTER TABLE ADD PROJECTION":
		return "create an index or a materialized view for these queries"
	case "ClickHouse merge() table function":
		return "combine the tables with UNION ALL"
	case "ClickHouse cluster() table function":
		return "read the table with the target's own cross-server access"
	case "ClickHouse ?: conditional operator":
		return "write CASE WHEN condition THEN value ELSE alternative END"
	}
	if strings.HasPrefix(name, "ClickHouse EXPLAIN ") && name != "ClickHouse EXPLAIN subquery" {
		return "EXPLAIN options are engine-specific; use plain EXPLAIN or the target's own options"
	}
	return ""
}

func (w *hazardWalk) vendorSyntaxName(n ast.Node) string {
	switch w.from {
	case dBigQuery:
		return bigQuerySyntax(n, w.to)
	case dClickHouse:
		if name := clickHouseOrderedSyntax(n, w.to); name != "" {
			return name
		}
		return clickHouseSyntax(n, w.to)
	case dPostgres:
		if name := postgresSymbolSyntax(n, w.to); name != "" {
			return name
		}
		return postgresCoverageSyntax(n, w.to)
	case dSQLite:
		return sqliteWarehouseSyntax(n, w.to)
	case keywords.DialectDuckDB:
		return duckDBWarehouseSyntax(n)
	}
	if name := administrativeVendorConstruct(n, w.from, w.to); name != "" {
		return name
	}
	switch w.from {
	case dSQLServer:
		return bindingSyntax(n, w.to)
	case dOracle:
		if name := oracleCoverageSyntax(n, w.to); name != "" {
			return name
		}
		return bindingSyntax(n, w.to)
	case dRedshift:
		return redshiftWarehouseSyntax(n)
	case dSnowflake:
		if f, ok := n.(*ast.FunctionCall); ok {
			if name := nthValueOriginSyntax(f, w.to); name != "" {
				return name
			}
		}
		return snowflakeCoverageSyntax(n, w.to)
	case dMySQL, dMariaDB:
		if f, ok := n.(*ast.FunctionCall); ok {
			if name := nthValueOriginSyntax(f, w.to); name != "" {
				return name
			}
		}
		if name := mysqlLiteralSyntax(n, w.to); name != "" {
			return name
		}
		if name := mysqlMariaDBSyntax(n, w.to); name != "" {
			return name
		}
		return bindingSyntax(n, w.to)
	}
	return ""
}

func bigQuerySyntax(n ast.Node, to keywords.SQLDialect) string {
	if name := bigQueryWarehouseSyntax(n); name != "" {
		return name
	}
	switch s := n.(type) {
	case *ast.ExtractExpression:
		if s.Weekday != "" {
			return "EXTRACT(WEEK(" + s.Weekday + "))"
		}
	case *ast.IntervalExpression:
		if s.Qualifier == "YEAR TO DAY" || s.Qualifier == "MONTH TO DAY" {
			return "INTERVAL " + s.Qualifier
		}
	case *ast.JoinClause:
		if s.Type == "LEFT" && s.Condition == nil && len(s.Using) == 0 && s.Right.TableFunc != nil && strings.EqualFold(s.Right.TableFunc.Name, "UNNEST") {
			return "LEFT JOIN UNNEST without ON"
		}
	case *ast.BinaryExpression:
		if f, ok := s.Right.(*ast.FunctionCall); ok && strings.EqualFold(f.Name, "UNNEST") && (s.Operator == "LIKE ANY" || s.Operator == "LIKE ALL") {
			return s.Operator + " UNNEST"
		}
	case *ast.TypedLiteral:
		if strings.HasPrefix(s.TypeName, "RANGE<") {
			return s.TypeName + " literal"
		}
	case *ast.WithExpression:
		return "BigQuery WITH expression"
	case *ast.SelectStatement:
		if s.Privacy != ast.NoPrivacyMode {
			return "SELECT WITH " + s.Privacy.String()
		}
	case *ast.FunctionCall:
		if clause := bigQueryAggregateSyntax(s); clause != "" {
			return clause
		}
		if strings.EqualFold(s.Name, "COLLATE") && s.NameQuote == 0 {
			return "BigQuery COLLATE()"
		}
	case *ast.TableConstraint:
		if s.Tail != nil && s.Tail.State == "NOT ENFORCED" {
			return s.Type + " NOT ENFORCED"
		}
	case *ast.ColumnConstraint:
		if s.Tail != nil && s.Tail.State == "NOT ENFORCED" {
			return s.Type + " NOT ENFORCED"
		}
	case *ast.CreateTableStatement:
		if s.Clone != nil {
			if s.Clone.SystemTime {
				return "CREATE TABLE CLONE FOR SYSTEM_TIME AS OF"
			}
			if s.Clone.Copy {
				return "CREATE TABLE COPY"
			}
			if to != dSnowflake {
				return "CREATE TABLE CLONE"
			}
		}
	case *ast.CreateViewStatement:
		if len(s.ColumnOptions) > 0 {
			return "view column OPTIONS"
		}
	case *ast.CreateMaterializedViewStatement:
		if s.PartitionExpr != nil || len(s.ClusterBy) > 0 {
			return "BigQuery materialized view PARTITION BY / CLUSTER BY"
		}
		if len(s.Options) > 0 {
			return "BigQuery materialized view OPTIONS"
		}
	case *ast.CreateRoutineStatement, *ast.DeclareStatement, *ast.ProcedureStatement:
		return googleSQLScriptSyntax(s)
	case *ast.CreateTableFunctionStatement:
		return s.TokenLiteral()
	case *ast.CreateIndexStatement:
		if s.Kind == "VECTOR" || s.Kind == "SEARCH" {
			return "CREATE " + s.Kind + " INDEX"
		}
	case *ast.DropStatement:
		switch s.ObjectType {
		case "SEARCH INDEX", "VECTOR INDEX", "ALL ROW ACCESS POLICIES", "TABLE FUNCTION":
			return s.TokenLiteral()
		}
	case *ast.AlterTableOperation:
		if s.Type == ast.SetDefaultCollate {
			return "ALTER TABLE SET DEFAULT COLLATE"
		}
	case *ast.ModelOptionsStatement:
		return s.TokenLiteral()
	case *ast.UndropSchemaStatement:
		if to != dSnowflake || s.IfNotExists {
			return s.TokenLiteral()
		}
	}
	return ""
}

func clickHouseSyntax(n ast.Node, to keywords.SQLDialect) string {
	if name := clickHouseStatementSyntax(n); name != "" {
		return name
	}
	switch s := n.(type) {
	case *ast.PipeQuery:
		return clickHousePipeSourceSyntax(s, to)
	case *ast.SelectStatement:
		return clickHouseSelectQuerySyntax(s)
	case *ast.JoinClause:
		if s.Type == "PASTE" {
			return "ClickHouse PASTE JOIN"
		}
	case *ast.FieldAccessExpression:
		if name := tupleFieldSyntax(s); name != "" {
			return name
		}
		if s.DynamicType {
			return "ClickHouse JSON .:Type access"
		}
		if s.Subobject {
			return "ClickHouse JSON .^ subobject access"
		}
		if s.AtPath {
			return "ClickHouse JSON .@ path access"
		}
	case *ast.TernaryExpression:
		if to != dGeneric {
			return "ClickHouse ?: conditional operator"
		}
	case *ast.TableReference:
		if f := s.TableFunc; f != nil && f.NameQuote == 0 && to != dGeneric && (strings.EqualFold(f.Name, "merge") || strings.EqualFold(f.Name, "cluster")) {
			return "ClickHouse " + f.Name + "() table function"
		}
	case *ast.AlterTableOperation:
		if s.Type == ast.AddProjection && to != dGeneric {
			if c := s.Constraint; c != nil && len(c.Exprs) == 1 {
				if p, ok := c.Exprs[0].(*ast.ClickHouseProjection); ok && len(p.Settings) > 0 {
					return "PROJECTION WITH SETTINGS"
				}
			}
			return "ALTER TABLE ADD PROJECTION"
		}
	case *ast.ExplainStatement:
		if s.InSubquery {
			return "ClickHouse EXPLAIN subquery"
		}
		if s.Options != "" && to != dGeneric {
			return "ClickHouse EXPLAIN " + strings.ToUpper(strings.TrimSpace(s.Options))
		}
	case *ast.DescribeStatement:
		if s.Source != nil {
			if _, ok := s.Source.(*ast.FunctionCall); ok {
				return "DESCRIBE table function"
			}
			return "DESCRIBE (SELECT)"
		}
	case *ast.FunctionCall:
		if strings.EqualFold(s.Name, "view") && len(s.Arguments) == 1 {
			if q, ok := s.Arguments[0].(*ast.SubqueryExpression); ok && q.Bare {
				return "ClickHouse view(SELECT)"
			}
		}
	case *ast.InsertStatement:
		if s.Extras != nil {
			if s.Extras.FunctionPartitionBy != nil {
				return "INSERT INTO FUNCTION PARTITION BY"
			}
			if name := clickHouseMapSettingsSyntax(s.Extras.Settings); name != "" {
				return name
			}
		}
		if s.Extras != nil && s.Extras.Infile != nil {
			return "INSERT FROM INFILE"
		}
		for _, col := range s.Columns {
			if _, ok := col.(*ast.StarExpression); ok {
				return "INSERT (* EXCEPT)"
			}
			if id, ok := col.(*ast.Identifier); ok {
				if id.Table != "" {
					return "dotted ClickHouse INSERT column"
				}
				if id.Name == "*" && id.Quotes == 0 {
					return "INSERT (*)"
				}
			}
		}
	case *ast.CreateTableStatement:
		if s.Clone != nil && s.Clone.As {
			return "CREATE TABLE CLONE AS"
		}
	case *ast.CreateMaterializedViewStatement:
		if s.RefreshEvery != nil {
			return "materialized view REFRESH EVERY"
		}
	case *ast.LiteralValue:
		if v, ok := s.Value.(string); ok && (s.Type == "float" || s.Type == "int") {
			if len(v) > 2 && v[0] == '0' && v[1]|0x20 == 'x' && s.Type == "float" {
				return "hexadecimal floating-point literal"
			}
			if strings.EqualFold(v, "nan") || strings.EqualFold(v, "inf") {
				return "ClickHouse " + v + " literal"
			}
			if strings.Contains(v, "_") && to != dPostgres && to != dSQLite {
				return "numeric literal with underscore separators"
			}
		}
	default:
		return clickHouseQueryExpressionSyntax(n, to)
	}
	return ""
}

// vendorSources says for which source dialects a check looks at a node type.
type vendorSources uint8

const (
	vendorSQLServer vendorSources = 1 << iota
	vendorOracle
	vendorWarehouse // Snowflake, Redshift and the database..table of SQL Server, in checkWarehouseSyntax
)

// vendorTypes are the node types of vendorConstruct and checkWarehouseSyntax.
// The walk table of a struct type holds its entry (structFlags.vendor), so
// the other types cost one comparison per node. A new case there needs its
// type here (TestVendorTypes).
var vendorTypes = map[reflect.Type]vendorSources{
	reflect.TypeFor[ast.AlterStatement]():              vendorWarehouse,
	reflect.TypeFor[ast.AlterTableOperation]():         vendorSQLServer | vendorOracle | vendorWarehouse,
	reflect.TypeFor[ast.AnonymousProcedureStatement](): vendorWarehouse,
	reflect.TypeFor[ast.BinaryExpression]():            vendorOracle,
	reflect.TypeFor[ast.CancelStatement]():             vendorWarehouse,
	reflect.TypeFor[ast.CastExpression]():              vendorSQLServer | vendorOracle,
	reflect.TypeFor[ast.ColumnConstraint]():            vendorSQLServer | vendorWarehouse,
	reflect.TypeFor[ast.CommentStatement]():            vendorWarehouse,
	reflect.TypeFor[ast.CreateGroupStatement]():        vendorWarehouse,
	reflect.TypeFor[ast.CreateIndexStatement]():        vendorSQLServer | vendorOracle | vendorWarehouse,
	reflect.TypeFor[ast.CreateTableStatement]():        vendorSQLServer | vendorOracle | vendorWarehouse,
	reflect.TypeFor[ast.CreateViewStatement]():         vendorSQLServer | vendorOracle | vendorWarehouse,
	reflect.TypeFor[ast.DatashareStatement]():          vendorWarehouse,
	reflect.TypeFor[ast.DeleteStatement]():             vendorWarehouse,
	reflect.TypeFor[ast.DescribeStatement]():           vendorWarehouse,
	reflect.TypeFor[ast.DropStatement]():               vendorWarehouse,
	reflect.TypeFor[ast.FetchClause]():                 vendorSQLServer | vendorOracle,
	reflect.TypeFor[ast.FieldAccessExpression]():       vendorOracle | vendorWarehouse,
	reflect.TypeFor[ast.FlowStatement]():               vendorWarehouse,
	reflect.TypeFor[ast.FunctionCall]():                vendorSQLServer | vendorOracle | vendorWarehouse,
	reflect.TypeFor[ast.InsertDialectFields]():         vendorSQLServer | vendorOracle,
	reflect.TypeFor[ast.InsertStatement]():             vendorWarehouse,
	reflect.TypeFor[ast.IntervalExpression]():          vendorSQLServer | vendorOracle,
	reflect.TypeFor[ast.IsPredicateExpression]():       vendorSQLServer | vendorOracle,
	reflect.TypeFor[ast.JSONObjectEntry]():             vendorSQLServer | vendorOracle,
	reflect.TypeFor[ast.LambdaParameter]():             vendorWarehouse,
	reflect.TypeFor[ast.LiteralValue]():                vendorOracle,
	reflect.TypeFor[ast.MergeStatement]():              vendorSQLServer | vendorOracle | vendorWarehouse,
	reflect.TypeFor[ast.NextValueForExpression]():      vendorSQLServer | vendorOracle,
	reflect.TypeFor[ast.ObjectLiteral]():               vendorSQLServer | vendorOracle | vendorWarehouse,
	reflect.TypeFor[ast.ReceiveStatement]():            vendorSQLServer | vendorOracle,
	reflect.TypeFor[ast.RedshiftPolicyStatement]():     vendorWarehouse,
	reflect.TypeFor[ast.SelectStatement]():             vendorWarehouse,
	reflect.TypeFor[ast.SendStatement]():               vendorSQLServer | vendorOracle,
	reflect.TypeFor[ast.SetOperation]():                vendorWarehouse,
	reflect.TypeFor[ast.SymmetricKeyStatement]():       vendorSQLServer | vendorOracle,
	reflect.TypeFor[ast.TableReference]():              vendorWarehouse,
	reflect.TypeFor[ast.TruncateStatement]():           vendorSQLServer | vendorOracle | vendorWarehouse,
	reflect.TypeFor[ast.UpdateStatement]():             vendorWarehouse,
	reflect.TypeFor[ast.UseStatement]():                vendorWarehouse,
	reflect.TypeFor[ast.WithClause]():                  vendorSQLServer | vendorOracle,
	reflect.TypeFor[ast.WriteExpression]():             vendorSQLServer | vendorOracle,
}

// vendorSource returns the flag of the check that the walk runs for its source.
func (w *hazardWalk) vendorSource() vendorSources {
	if w.from == w.to {
		return 0
	}
	switch {
	case w.translate && w.from == dSQLServer:
		return vendorSQLServer
	case w.translate && w.from == dOracle:
		return vendorOracle
	case !w.translate && (w.from == dSnowflake || w.from == dRedshift || w.from == dSQLServer && w.to == dSnowflake):
		return vendorWarehouse
	}
	return 0
}

// vendorConstruct runs on the source tree. In particular the target-side
// check would be too late for FETCH APPROX, which row-limit rewrites can
// already have turned into a plain LIMIT.
func (w *hazardWalk) vendorConstruct(node any) string {
	switch s := node.(type) {
	case *ast.ColumnConstraint:
		if s.Type == "REFERENCES" && s.Keyword == "FOREIGN KEY" && !dialect.Dialect(w.to).SupportsInlineForeignKey() {
			return "inline FOREIGN KEY REFERENCES"
		}
	case *ast.MergeStatement:
		if s.Top != nil {
			return "MERGE TOP"
		}
		if w.from == dOracle && !w.checksTarget() && w.to != dGeneric { // checkMerge has the other targets
			for _, c := range s.WhenClauses {
				if c != nil && c.Action != nil && (c.Action.Where != nil || c.Action.DeleteWhere != nil) {
					return "Oracle MERGE action with WHERE"
				}
			}
		}
	case *ast.InsertDialectFields:
		if len(s.TableHints) > 0 {
			return "INSERT WITH (table hints)"
		}
	case *ast.WithClause:
		if s.Prefix != nil && s.Prefix.ChangeTrackingContext != nil {
			return "WITH CHANGE_TRACKING_CONTEXT"
		}
		if s.Prefix != nil {
			return "WITH XMLNAMESPACES"
		}
	case *ast.NextValueForExpression:
		if s.Over != nil {
			return "NEXT VALUE FOR ... OVER"
		}
	case *ast.WriteExpression:
		return "UPDATE .WRITE"
	case *ast.TruncateStatement:
		if len(s.Partitions) > 0 {
			return "TRUNCATE WITH (PARTITIONS)"
		}
	case *ast.CreateTableStatement:
		if s.OfType != "" {
			return "CREATE TABLE OF"
		}
		if s.ClusterName != nil {
			return "CREATE TABLE CLUSTER"
		}
		if w.from == dSQLServer {
			for _, o := range s.Options {
				if o.Name == "TEXTIMAGE_ON" {
					return "CREATE TABLE TEXTIMAGE_ON"
				}
			}
		}
	case *ast.CreateIndexStatement:
		if s.Kind == "VECTOR" {
			return "CREATE VECTOR INDEX"
		}
		if s.Fulltext != nil {
			return "CREATE FULLTEXT INDEX ... KEY INDEX"
		}
		if s.IndexType != nil {
			return "INDEXTYPE IS"
		}
	case *ast.CreateViewStatement:
		if s.Duality {
			return "JSON RELATIONAL DUALITY VIEW"
		}
	case *ast.AlterTableOperation:
		if s.DropContinuation {
			return "ALTER TABLE DROP CONSTRAINT, COLUMN"
		}
		if s.Type == ast.DropColumn && s.Parenthesized {
			return "ALTER TABLE DROP (columns)"
		}
	case *ast.SymmetricKeyStatement:
		return s.Action + " SYMMETRIC KEY"
	case *ast.SendStatement:
		return "SEND ON CONVERSATION"
	case *ast.ReceiveStatement:
		return "RECEIVE"
	case *ast.CastExpression:
		if s.ConversionDefault != nil {
			return "CAST DEFAULT ON CONVERSION ERROR"
		}
	case *ast.FetchClause:
		if s.Approx {
			return "FETCH APPROX"
		}
	case *ast.LiteralValue:
		if w.from == dOracle && s.Type == "float" {
			if v, ok := s.Value.(string); ok && len(v) > 0 {
				switch v[len(v)-1] {
				case 'd', 'D':
					return "Oracle BINARY_DOUBLE literal"
				case 'f', 'F':
					return "Oracle BINARY_FLOAT literal"
				}
			}
		}
	case *ast.IntervalExpression:
		if s.YearPrecision != nil {
			return "INTERVAL YEAR(p)"
		}
	case *ast.BinaryExpression:
		if w.from == dOracle && (s.Operator == "MEMBER" || s.Operator == "NOT MEMBER" || s.Operator == "MEMBER OF" || s.Operator == "NOT MEMBER OF" || strings.Contains(s.Operator, "MULTISET")) {
			return s.Operator
		}
	case *ast.IsPredicateExpression:
		if s.Predicate == "OF" || s.Predicate == "EMPTY" || s.Predicate == "A SET" {
			return "IS " + s.Predicate
		}
	case *ast.ObjectLiteral:
		if s.JSON {
			return "Oracle JSON {...}"
		}
	case *ast.FieldAccessExpression:
		if w.from == dOracle && s.IsCall && strings.EqualFold(s.Field, "getClobVal") {
			return "XMLType.getClobVal()"
		}
	case *ast.JSONObjectEntry:
		if s.FormatJSON {
			return "JSON_OBJECT FORMAT JSON"
		}
	case *ast.FunctionCall:
		return w.vendorCall(s)
	}
	return ""
}

func (w *hazardWalk) vendorCall(f *ast.FunctionCall) string {
	if f.NameQuote != 0 {
		return ""
	}
	switch {
	case w.from == dSQLServer && (strings.EqualFold(f.Name, "OPENXML") || strings.EqualFold(f.Name, "VECTOR_SEARCH") || strings.EqualFold(f.Name, "CHANGETABLE")):
		return f.Name
	case w.from == dOracle && strings.EqualFold(f.Name, "CURSOR") && len(f.Arguments) == 1:
		if q, ok := f.Arguments[0].(*ast.SubqueryExpression); ok && q.Bare {
			return "CURSOR(SELECT ...)"
		}
	case w.from == dOracle && strings.EqualFold(f.Name, "XMLQUERY"):
		return "XMLQUERY RETURNING CONTENT"
	case strings.EqualFold(f.Name, "JSON_OBJECT") || strings.EqualFold(f.Name, "JSON_ARRAY"):
		if len(f.Arguments) == 1 {
			if id, ok := f.Arguments[0].(*ast.Identifier); ok && id.Name == "*" && w.from == dOracle {
				return "JSON_OBJECT(*)"
			}
		}
		if f.Extras != nil && len(f.Extras.Tail) > 0 {
			if w.to == dOracle && w.from == dSQLServer {
				return ""
			}
			return f.Name + " options"
		}
	}
	return ""
}

// vendorRefusalBeforeDuckDB names the clauses of the source dialect before the
// general refusal of every translation from or to DuckDB. refuseDuckDB calls it
// only when vendorSyntaxNeeded says that there may be one.
func vendorRefusalBeforeDuckDB(sql string, from, to keywords.SQLDialect) error {
	tree, err := parser.ParseWithDialectKeepingExecutableComments(sql, from)
	if err != nil {
		return nil
	}
	defer ast.ReleaseAST(tree)
	refused := refusals{to: to}
	for i, stmt := range tree.Statements {
		if err := checkVendorSyntax(stmt, from, to); err != nil {
			refused.add(i, err)
		}
	}
	return refused.err(tree)
}
