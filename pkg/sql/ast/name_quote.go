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

package ast

import (
	"bytes"
	"strings"
	"unicode"
)

// NameQuote records how a name was delimited in the source, for the names
// the AST keeps as plain strings (aliases, table, function and CTE names) and
// for the parts of an Identifier. It packs three facts into one byte:
//
//   - which dot-separated parts of the name were written as delimited
//     identifiers that must stay delimited to keep their meaning (a name
//     quoted for its letter case, such as "CreatedAt", or a keyword such as
//     "table"). Part 0 is the last part of the name, part 1 the one before
//     it, and so on; up to five parts are recorded.
//   - the delimiter the source used: ANSI double quotes, MySQL backticks or
//     SQL Server brackets. Renderers use it both for the recorded parts and
//     for parts that need delimiters because of their content (a space, a
//     reserved word), so a MySQL `exists` alias is written back with
//     backticks rather than in double quotes, which MySQL reads as a string.
//   - BareHash: the name was written bare in the source although a bare
//     rendering would normally be refused: in Oracle, where '#' may appear in
//     an identifier after its first character (s.serial#), or where a word
//     from the reserved-name list was accepted bare as an alias (AS share in
//     MySQL or Snowflake). Such a part is written bare again; delimiting it
//     would make it case-sensitive or, in MySQL, turn it into a string.
//   - Whole: the name is one delimited token whose text contains dots
//     (BigQuery `project.dataset.table`). It is written back as that single
//     token instead of being split into dotted parts. It shares the mark of
//     the fifth part, which only a name of five parts has, so it is valid for
//     a token with at most MaxWholeDots dots.
//
// The zero value means "nothing recorded": names are then quoted only when
// their content requires it, in ANSI double quotes. Parts that were
// delimited in the source but read the same bare (a lowercase "users" in
// PostgreSQL) are not recorded, so formatting still drops those quotes.
type NameQuote uint8

const (
	nameQuoteMaxParts                = 5
	nameQuotePartsMask     NameQuote = 1<<nameQuoteMaxParts - 1
	nameQuoteStyleShift              = nameQuoteMaxParts
	nameQuoteStyleMask     NameQuote = 3 << nameQuoteStyleShift
	nameQuoteBareHash      NameQuote = 1 << 7
	nameQuoteStyleANSI     NameQuote = 1 << nameQuoteStyleShift
	nameQuoteStyleBacktick NameQuote = 2 << nameQuoteStyleShift
	nameQuoteStyleBracket  NameQuote = 3 << nameQuoteStyleShift
)

// NameQuoteOf returns a NameQuote that records the delimiter style ('"',
// '`' or '[') and marks no part. Any other rune records no style.
func NameQuoteOf(style rune) NameQuote {
	return NameQuote(0).WithStyle(style)
}

// QuotedName returns a NameQuote for a single-part name that was written
// delimited with style and must stay delimited.
func QuotedName(style rune) NameQuote {
	return NameQuoteOf(style).WithPart(0)
}

// WithStyle returns q with its delimiter set to style ('"', '`' or '[').
// Any other rune clears the recorded style.
func (q NameQuote) WithStyle(style rune) NameQuote {
	q &^= nameQuoteStyleMask
	switch style {
	case '"':
		q |= nameQuoteStyleANSI
	case '`':
		q |= nameQuoteStyleBacktick
	case '[':
		q |= nameQuoteStyleBracket
	}
	return q
}

// WithPart returns q with part i (0 = the last part) marked as delimited.
// Parts beyond the fifth are ignored.
func (q NameQuote) WithPart(i int) NameQuote {
	if i < 0 || i >= nameQuoteMaxParts {
		return q
	}
	return q | 1<<uint(i)
}

// AppendPart returns q extended by one more trailing part: the parts already
// recorded move one position towards the front of the name, and the new last
// part is marked when keep is true. Parsers build the NameQuote of a dotted
// name by calling it once per part, left to right.
func (q NameQuote) AppendPart(keep bool) NameQuote {
	parts := (q << 1) & nameQuotePartsMask
	if keep {
		parts |= 1
	}
	return q&^nameQuotePartsMask | parts
}

// DropsOnAppend reports whether appending one more part to q pushes the
// first recorded part out of the mark capacity, so that its delimiters can no
// longer be preserved (a sixth part, or a whole-path mark followed by more
// parts). The parser records the position (AST.NoteLostNameDelimiter) and the
// formatter refuses such input rather than write the name without them.
func (q NameQuote) DropsOnAppend() bool { return q.Part(nameQuoteMaxParts - 1) }

// MaxWholeDots is the most dots a single delimited token can contain and
// still be recorded as a whole path (see WithWhole).
const MaxWholeDots = nameQuoteMaxParts - 2

// Whole reports whether the mark that WithWhole sets is present. The mark is
// the one of the fifth part of a dotted name, which a name of fewer than five
// parts never carries, so a renderer must read it as a whole-path mark only
// for a name whose text has fewer than five parts (see WholeFor).
func (q NameQuote) Whole() bool { return q.Part(nameQuoteMaxParts - 1) }

// WholeFor reports whether q marks name, which has dots in its text, as one
// delimited token (BigQuery `project.dataset.table`) rather than as dotted
// parts.
func (q NameQuote) WholeFor(name string) bool {
	return q.Whole() && q.Part(0) && countNameParts(name) < nameQuoteMaxParts
}

// WithWhole returns q marked as a single delimited token containing dots. It
// is only valid for a token with at most MaxWholeDots dots; a caller must not
// use it for a longer one.
func (q NameQuote) WithWhole() NameQuote { return q | 1<<(nameQuoteMaxParts-1) }

// WithParts returns q with the part marks of other added; the style of
// other is used when q records none.
func (q NameQuote) WithParts(other NameQuote) NameQuote {
	q |= other & nameQuotePartsMask
	if q&nameQuoteStyleMask == 0 {
		q |= other & nameQuoteStyleMask
	}
	return q
}

// Part reports whether part i (0 = the last part) must stay delimited.
func (q NameQuote) Part(i int) bool {
	if i < 0 || i >= nameQuoteMaxParts {
		return false
	}
	return q&(1<<uint(i)) != 0
}

// HasParts reports whether any part must stay delimited.
func (q NameQuote) HasParts() bool { return q&nameQuotePartsMask != 0 }

// HasStyle reports whether q records a delimiter style.
func (q NameQuote) HasStyle() bool { return q&nameQuoteStyleMask != 0 }

// Style returns the recorded delimiter: '"', '`' or '['. It is '"' when no
// style is recorded.
func (q NameQuote) Style() rune {
	switch q & nameQuoteStyleMask {
	case nameQuoteStyleBacktick:
		return '`'
	case nameQuoteStyleBracket:
		return '['
	}
	return '"'
}

// WithDefaultStyle returns q with its delimiter set to style when q records
// none. Renderers that know the target dialect use it so names that need
// delimiters only because of their content use the dialect's delimiter.
func (q NameQuote) WithDefaultStyle(style rune) NameQuote {
	if q.HasStyle() {
		return q
	}
	return q.WithStyle(style)
}

// BareHash reports whether the name was written bare in the source: an
// Oracle name that may contain '#' after its first character, a T-SQL
// variable name such as @@global, or a reserved word accepted bare as an
// alias (see NameQuote).
func (q NameQuote) BareHash() bool { return q&nameQuoteBareHash != 0 }

// WithBareHash returns q with the BareHash mark set to on.
func (q NameQuote) WithBareHash(on bool) NameQuote {
	if on {
		return q | nameQuoteBareHash
	}
	return q &^ nameQuoteBareHash
}

// IdentifierCaseFolding describes how a dialect matches the letter case of
// unquoted identifiers, which decides whether a name quoted only for its
// case needs its quotes.
type IdentifierCaseFolding uint8

const (
	// FoldNone: quoting does not change how a name's case is matched
	// (MySQL, MariaDB, SQL Server, SQLite, ClickHouse, BigQuery).
	FoldNone IdentifierCaseFolding = iota
	// FoldLower: unquoted names fold to lower case (PostgreSQL, Redshift,
	// generic SQL), so a quoted name with an upper-case letter differs.
	FoldLower
	// FoldUpper: unquoted names fold to upper case (Oracle, Snowflake), so
	// a quoted name with a lower-case letter differs.
	FoldUpper
)

// DelimitedNameMustStayQuoted reports whether a name that the source wrote as
// a delimited identifier must keep its delimiters to mean the same name: it
// contains a character a bare identifier cannot, it is a word the parser
// rejects bare in some name position, or the dialect would fold it bare to a
// different name (see IdentifierCaseFolding). Keywords outside the parser's
// reserved-name lists are the caller's to check.
func DelimitedNameMustStayQuoted(name string, fold IdentifierCaseFolding) bool {
	if name == "" || !isBareNameChars(name, false) || isReservedName(name, false) {
		return true
	}
	if fold == FoldNone {
		return false
	}
	upper := fold == FoldUpper
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z':
			if !upper {
				return true
			}
		case c >= 'a' && c <= 'z':
			if upper {
				return true
			}
		case c >= 0x80:
			for _, r := range name[i:] {
				if (!upper && unicode.IsUpper(r)) || (upper && unicode.IsLower(r)) {
					return true
				}
			}
			return false
		}
	}
	return false
}

// isOracleBareName reports whether name can be written bare in Oracle: a
// letter followed by letters, digits, '_', '$' and '#'.
func isOracleBareName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		switch {
		case unicode.IsLetter(r):
		case i > 0 && (r == '_' || r == '$' || r == '#' || unicode.IsDigit(r)):
		case i > 0 && r >= 0x80 && (unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Pc, r)):
		default:
			return false
		}
	}
	return true
}

// partDelimited reports whether one part of a name is written delimited:
// it is recorded as kept, or its content needs delimiters (need) and it is
// not an Oracle bare name with '#' recorded as such.
func partDelimited(part string, keep, need bool, q NameQuote) bool {
	if keep {
		return true
	}
	if need && q.BareHash() {
		if isBareNameChars(part, false) {
			return false // only a reserved word, which the source wrote bare
		}
		if strings.IndexByte(part, '#') > 0 && isOracleBareName(part) && !isReservedName(part, true) {
			return false
		}
		if v := strings.TrimLeft(part, "@"); len(v) < len(part) && v != "" && isBareNameChars(v, false) {
			return false // a T-SQL variable name such as @@global
		}
		if isDashedName(part) {
			return false // a BigQuery dashed project or table name (my-project)
		}
	}
	return need
}

// isDashedName reports whether part is plain words joined by single dashes
// (my-project), the BigQuery dashed path part the parser reads bare.
func isDashedName(part string) bool {
	if strings.IndexByte(part, '-') < 0 {
		return false
	}
	for i, w := range strings.Split(part, "-") {
		if w == "" || i == 0 && !isBareNameChars(w, false) {
			return false
		}
		for j := 0; j < len(w); j++ {
			c := w[j]
			if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
				return false
			}
		}
	}
	return true
}

// writeNamePart writes part delimited with style when delimited is true and
// bare otherwise.
func writeNamePart(buf *bytes.Buffer, part string, delimited bool, style rune) {
	if delimited {
		writeDelimitedIdentifier(buf, part, style)
		return
	}
	buf.WriteString(part)
}

// writeNameQ writes a CTE name, a column-list entry or a select-item alias
// like writeName, honouring the delimiters recorded in q.
func writeNameQ(buf *bytes.Buffer, name string, q NameQuote) {
	if q == 0 {
		writeName(buf, name)
		return
	}
	writeNamePart(buf, name, partDelimited(name, q.Part(0), nameNeedsQuoting(name, false), q), q.Style())
}

// writeTableAliasQ writes a table alias like writeTableAlias, honouring the
// delimiters recorded in q.
func writeTableAliasQ(buf *bytes.Buffer, name string, q NameQuote) {
	if q == 0 {
		writeTableAlias(buf, name)
		return
	}
	writeNamePart(buf, name, partDelimited(name, q.Part(0), tableAliasNeedsQuoting(name), q), q.Style())
}

// writeNameListQ writes names separated by ", ", quoting each as needed; qs, when
// not nil, holds the NameQuote of each name by index.
func writeNameListQ(buf *bytes.Buffer, names []string, qs []NameQuote) {
	for i, n := range names {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeNameQ(buf, n, nameQuoteAt(qs, i))
	}
}

// writeColumnNameListQ writes names separated by ", " like
// writeColumnNameList; qs, when not nil, holds the NameQuote of each name.
func writeColumnNameListQ(buf *bytes.Buffer, names []string, qs []NameQuote) {
	for i, n := range names {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeTableAliasQ(buf, n, nameQuoteAt(qs, i))
	}
}

// nameQuoteAt returns qs[i], or the zero NameQuote when qs is too short.
func nameQuoteAt(qs []NameQuote, i int) NameQuote {
	if i < len(qs) {
		return qs[i]
	}
	return 0
}

// countNameParts returns the number of dot-separated parts of name.
func countNameParts(name string) int {
	return strings.Count(name, ".") + 1
}

// writeQualifiedNameQ writes a possibly dotted table or view name like
// writeQualifiedName, honouring the delimiters recorded in q.
func writeQualifiedNameQ(buf *bytes.Buffer, name string, q NameQuote) {
	writeQualifiedNameDots(buf, name, q, 0)
}

// writeQualifiedNameDots is writeQualifiedNameQ for a name with dots inside
// its parts (see NameDots).
func writeQualifiedNameDots(buf *bytes.Buffer, name string, q NameQuote, d NameDots) {
	// A delimited part such as [@t] or "@s.x" can look like a Snowflake stage
	// or a table variable; without its delimiters it names another object. A path
	// (@stage/dir) is a stage either way.
	if q == 0 || name == "" ||
		(isStageReference(name) && d == 0 && (!q.HasParts() || strings.IndexByte(name, '/') >= 0) && !q.WholeFor(name)) ||
		(isQueryParameterName(name) && q&(nameQuotePartsMask|nameQuoteStyleMask) == 0) {
		writeQualifiedName(buf, name)
		return
	}
	style := q.Style()
	if q.WholeFor(name) {
		writeDelimitedIdentifier(buf, name, style)
		return
	}
	d = d.valid(name, q, 0, 0)
	dots := countNameParts(name) - 1
	idx := d.partCount(name, 0) - 1
	for {
		part, rest, left, more := d.cutPart(name, dots, 0)
		// SQL Server db..[t]: the omitted schema is written as nothing.
		need := part == "" && style != '[' || part != "" && nameNeedsQuoting(part, true)
		writeNamePart(buf, part, partDelimited(part, q.Part(idx), need, q), style)
		if !more {
			return
		}
		buf.WriteByte('.')
		name, dots = rest, left
		idx--
	}
}

// writeFunctionNameQ writes a possibly schema-qualified function name like
// writeFunctionName, honouring the delimiters recorded in q: a part written
// delimited in the source (s."select", "MySchema"."MyFunc") keeps its
// delimiters, while bare keyword parts (DBMS_RANDOM.VALUE) stay bare.
func writeFunctionNameQ(buf *bytes.Buffer, name string, q NameQuote) {
	writeFunctionNameDots(buf, name, q, 0)
}

// writeFunctionNameDots is writeFunctionNameQ for a name with dots inside its
// parts (see NameDots).
func writeFunctionNameDots(buf *bytes.Buffer, name string, q NameQuote, d NameDots) {
	if q == 0 || name == "" {
		writeFunctionName(buf, name)
		return
	}
	style := q.Style()
	multi := strings.IndexByte(name, '.') >= 0
	if multi && q.WholeFor(name) {
		// One delimited token whose text has dots ("a.b"(1)): splitting it
		// would read as the function b of schema a.
		writeDelimitedIdentifier(buf, name, style)
		return
	}
	d = d.valid(name, q, 0, 0)
	dots := countNameParts(name) - 1
	idx := d.partCount(name, 0) - 1
	for {
		part, rest, left, more := d.cutPart(name, dots, 0)
		need := functionNamePartNeedsQuoting(part, !multi)
		writeNamePart(buf, part, partDelimited(part, q.Part(idx), need, q), style)
		if !more {
			return
		}
		buf.WriteByte('.')
		name, dots = rest, left
		idx--
	}
}

// writeIdentifierQualifier writes the Table qualifier of an Identifier,
// quoting each part like writeDottedIdentifierStyle and additionally every
// part recorded in q. The qualifier's last part is part 1 of the whole
// reference (the column name is part 0). d describes the whole reference,
// in which after dots follow the qualifier.
func writeIdentifierQualifier(buf *bytes.Buffer, table string, style rune, q NameQuote, d NameDots, after int) {
	d = d.valid(table, q, after, 1)
	dots := countNameParts(table) - 1
	idx := d.partCount(table, after)
	for {
		part, rest, left, more := d.cutPart(table, dots, after)
		need := isReservedName(part, true) || identifierNeedsQuoting(part)
		writeNamePart(buf, part, partDelimited(part, q.Part(idx), need, q), style)
		if !more {
			return
		}
		buf.WriteByte('.')
		table, dots = rest, left
		idx--
	}
}

// quoteWith renders name through write into a pooled buffer.
func quoteWith(name string, q NameQuote, write func(*bytes.Buffer, string, NameQuote)) string {
	buf := getBuf()
	defer putBuf(buf)
	write(buf, name, q)
	return buf.String()
}

// QuoteNameWith returns a single-part name (a CTE name, a CTE/view
// column-list entry, a select-item alias) as QuoteName does, honouring the
// delimiters recorded in q: a part recorded as delimited keeps its
// delimiters, and any delimiters are written in q's style.
func QuoteNameWith(name string, q NameQuote) string {
	if q == 0 || (!q.HasParts() && !nameNeedsQuoting(name, false)) {
		return QuoteName(name)
	}
	return quoteWith(name, q, writeNameQ)
}

// ClickHouseAliasNeedsAS reports whether ClickHouse reads a bare word after a
// table as something else than its alias: a join modifier (any LEFT JOIN), or
// the start of SAMPLE, FORMAT, SETTINGS, WINDOW or PARALLEL WITH. After AS it is an alias.
func ClickHouseAliasNeedsAS(name string) bool {
	for _, w := range [...]string{"ANY", "ALL", "ASOF", "SEMI", "ANTI", "GLOBAL", "LOCAL", "PASTE", "SAMPLE", "FORMAT", "PARALLEL", "SIMILAR", "SETTINGS", "WINDOW"} {
		if strings.EqualFold(name, w) {
			return true
		}
	}
	return false
}

// TableAliasNeedsAS reports whether a table alias written bare must follow AS
// to read back as an alias. QUALIFY, PIVOT and UNPIVOT start a clause after a
// table reference in some dialects (Snowflake, BigQuery, ClickHouse, Redshift,
// Oracle, SQL Server), so "FROM t qualify" is the clause there while
// "FROM t AS qualify" is an alias in all of them. The words stay unquoted,
// because quoting would change how a case-folding dialect resolves the alias.
// An alias written with its own delimiters (q) needs no AS.
func TableAliasNeedsAS(name string, q NameQuote) bool {
	if q != 0 && q.HasParts() {
		return false
	}
	switch len(name) {
	case 7:
		return strings.EqualFold(name, "QUALIFY") || strings.EqualFold(name, "UNPIVOT")
	case 5:
		return strings.EqualFold(name, "PIVOT")
	}
	return false
}

// QuoteTableAliasWith returns a table alias as QuoteTableAlias does,
// honouring the delimiters recorded in q.
func QuoteTableAliasWith(name string, q NameQuote) string {
	if q == 0 || (!q.HasParts() && !tableAliasNeedsQuoting(name)) {
		return QuoteTableAlias(name)
	}
	return quoteWith(name, q, writeTableAliasQ)
}

// QuoteColumnNameWith returns a single-part DDL column name or column-list
// entry as QuoteColumnName does, honouring the delimiters recorded in q.
func QuoteColumnNameWith(name string, q NameQuote) string {
	return QuoteTableAliasWith(name, q)
}

// QuoteQualifiedNameWith returns a dotted table or view name as
// QuoteQualifiedName does, honouring the delimiters recorded in q.
func QuoteQualifiedNameWith(name string, q NameQuote) string {
	if q == 0 || name == "" || (!q.HasParts() && !qualifiedNameNeedsQuoting(name)) {
		return QuoteQualifiedName(name)
	}
	return quoteWith(name, q, writeQualifiedNameQ)
}

// QuoteFunctionNameWith returns a possibly qualified function name as the
// SQL() of a FunctionCall writes it, honouring the delimiters recorded in q.
func QuoteFunctionNameWith(name string, q NameQuote) string {
	return quoteWith(name, q, writeFunctionNameQ)
}

// writeQualifiedNameListQ writes names with their delimiters and inner dots.
func writeQualifiedNameListQ(buf *bytes.Buffer, names []string, qs []NameQuote, ds []NameDots) {
	for i, n := range names {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeQualifiedNameDots(buf, n, nameQuoteAt(qs, i), dotsAt(ds, i))
	}
}

// writeConstraintNameQ writes a table constraint name like
// writeConstraintName, honouring the delimiters recorded in q.
func writeConstraintNameQ(buf *bytes.Buffer, name string, q NameQuote) {
	if q == 0 {
		writeConstraintName(buf, name)
		return
	}
	writeNamePart(buf, name, partDelimited(name, q.Part(0), constraintNameNeedsQuoting(name), q), q.Style())
}

// QuoteConstraintNameWith returns a table constraint name as
// QuoteConstraintName does, honouring the delimiters recorded in q.
func QuoteConstraintNameWith(name string, q NameQuote) string {
	if q == 0 || (!q.HasParts() && !constraintNameNeedsQuoting(name)) {
		return QuoteConstraintName(name)
	}
	return quoteWith(name, q, writeConstraintNameQ)
}
