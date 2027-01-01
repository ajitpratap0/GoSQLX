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

// This file implements SQL() string methods on all AST node types,
// enabling AST→SQL roundtrip serialization.
package ast

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// bufPool reuses bytes.Buffer instances for SQL serialization.
//
// bytes.Buffer is used instead of strings.Builder because Reset() truncates
// the buffer to length 0 but keeps its backing array, so a pooled buffer
// actually carries its grown capacity into the next call. strings.Builder's
// Reset() sets its slice to nil, which meant the previous pool only reused
// the 32-byte header. buf.String() copies the bytes, so a returned string
// never aliases the pooled array; a pooled buffer carries capacity only,
// never content, and no AST node retains one.
var bufPool = sync.Pool{
	New: func() any {
		return new(bytes.Buffer)
	},
}

// getBuf retrieves an empty bytes.Buffer from the pool.
// Always pair with putBuf (normally via defer).
func getBuf() *bytes.Buffer {
	b, ok := bufPool.Get().(*bytes.Buffer)
	if !ok {
		b = new(bytes.Buffer)
	}
	b.Reset()
	return b
}

// putBuf resets b and returns it to the pool. Buffers that grew beyond
// 64 KiB are dropped to avoid pinning excess memory.
func putBuf(b *bytes.Buffer) {
	if b == nil {
		return
	}
	if b.Cap() > 64*1024 {
		return
	}
	b.Reset()
	bufPool.Put(b)
}

// SQL returns the SQL string representation of the AST. It cannot report an
// error, so check LostNameDelimiter first when a name may not be writable with
// its delimiters; the formatter refuses such a tree.
func (a AST) SQL() string {
	buf := getBuf()
	defer putBuf(buf)
	first := true
	previousBatch := false
	for _, stmt := range a.Statements {
		if stmt == nil {
			continue
		}
		_, isBatch := stmt.(*BatchSeparator)
		if !first {
			if previousBatch || isBatch {
				buf.WriteByte('\n')
			} else {
				buf.WriteString(";\n")
			}
		}
		first = false
		writeStmt(buf, stmt)
		previousBatch = isBatch
	}
	return buf.String()
}

// ============================================================
// Expressions
// ============================================================

// SQL returns the SQL representation of the identifier.
// A Quoted name (written as a double-quoted identifier in the source) that is
// a reserved word ("select", "key", "null") is re-quoted so it re-parses as a
// name. Names, and each part of the Table qualifier, are otherwise
// double-quoted only when they contain characters other than letters, digits,
// '_', '*' and '.', or when Quotes records that the source delimited them for
// a reason a bare rendering would lose (letter case, a keyword). The
// delimiters are those of Quotes' style, else QuoteStyle, else ANSI double
// quotes.
func (i *Identifier) SQL() string {
	if i == nil {
		return ""
	}
	if i.Table == "" && !i.Quoted && i.QuoteStyle == 0 && isVariableName(i.Name) {
		return i.Name
	}
	if i.Table != "" && isPositionalColumnName(i.Name) && !i.Quotes.HasParts() && !qualifierNeedsQuoting(i.Table) {
		return i.Table + "." + i.Name // Snowflake t.$1
	}
	if !i.Quotes.HasParts() && !i.quotedReserved() && !identifierNeedsQuoting(i.Name) && (i.Table == "" || !qualifierNeedsQuoting(i.Table)) {
		if i.Table == "" {
			return i.Name
		}
		return i.Table + "." + i.Name
	}
	buf := getBuf()
	defer putBuf(buf)
	i.writeSQL(buf)
	return buf.String()
}

func (i *Identifier) writeSQL(buf *bytes.Buffer) {
	if i == nil {
		return
	}
	if i.Table == "" && !i.Quoted && i.QuoteStyle == 0 && isVariableName(i.Name) {
		buf.WriteString(i.Name)
		return
	}
	style := i.QuoteStyle
	if i.Quotes.HasStyle() {
		style = i.Quotes.Style()
	}
	if i.Table != "" {
		if i.Quotes == 0 {
			writeDottedIdentifierStyle(buf, i.Table, style)
		} else {
			after := 1
			if i.dots != 0 {
				after += strings.Count(i.Name, ".")
			}
			writeIdentifierQualifier(buf, i.Table, style, i.Quotes, i.dots, after)
		}
		buf.WriteByte('.')
		if isPositionalColumnName(i.Name) {
			buf.WriteString(i.Name) // Snowflake t.$1
			return
		}
	}
	need := i.quotedReserved() || identifierNeedsQuoting(i.Name)
	if i.Quotes != 0 {
		need = partDelimited(i.Name, i.Quotes.Part(0), need, i.Quotes)
	}
	writeNamePart(buf, i.Name, need, style)
}

// quotedReserved reports whether i is a delimited name that must stay
// delimited: a reserved word, which would not re-parse as a name, or a name
// containing '$', which standard SQL, BigQuery and ClickHouse do not accept
// bare (the renderer does not know the dialect, so a '$' name the source
// delimited stays delimited; one the source wrote bare stays bare).
func (i *Identifier) quotedReserved() bool {
	return (i.Quoted || i.QuoteStyle != 0) &&
		(isReservedName(i.Name, false) || strings.IndexByte(i.Name, '$') >= 0)
}

// qualifierNeedsQuoting reports whether some dot-separated part of the
// non-empty qualifier name would be quoted by writeDottedIdentifier.
func qualifierNeedsQuoting(name string) bool {
	if identifierNeedsQuoting(name) || name[0] == '.' || name[len(name)-1] == '.' ||
		strings.Contains(name, "..") {
		return true
	}
	for {
		dot := strings.IndexByte(name, '.')
		if dot < 0 {
			return isReservedName(name, true)
		}
		if isReservedName(name[:dot], true) {
			return true
		}
		name = name[dot+1:]
	}
}

// writeDottedIdentifier writes a possibly multi-part qualifier such as
// "db.t" or "c.s.t", quoting each dot-separated part on its own so that
// "my-db.t" renders as "my-db".t (two identifiers) rather than "my-db.t"
// (one). A part that is a word the parser rejects bare in every name
// position ("from", "select") is quoted too, matching the table alias it
// refers to (see tableAliasNeedsQuoting). A dot is always treated as a part
// separator; see Identifier.Table.
func writeDottedIdentifier(buf *bytes.Buffer, name string) {
	for {
		dot := strings.IndexByte(name, '.')
		part := name
		if dot >= 0 {
			part = name[:dot]
		}
		if isReservedName(part, true) {
			writeQuotedIdentifier(buf, part)
		} else {
			writeSafeIdentifier(buf, part)
		}
		if dot < 0 {
			return
		}
		buf.WriteByte('.')
		name = name[dot+1:]
	}
}

const (
	identifierByteOther = iota
	identifierByteWord
	identifierByteDigit
	identifierByteDot
	identifierByteDollar
	identifierByteNonASCII
)

var identifierByteClass = func() (classes [256]uint8) {
	for i := range classes {
		c := byte(i)
		switch {
		case c >= 0x80:
			classes[i] = identifierByteNonASCII
		case c|0x20 >= 'a' && c|0x20 <= 'z', c == '_', c == '*':
			classes[i] = identifierByteWord
		case c >= '0' && c <= '9':
			classes[i] = identifierByteDigit
		case c == '.':
			classes[i] = identifierByteDot
		case c == '$':
			classes[i] = identifierByteDollar
		}
	}
	return
}()

// identifierNeedsQuoting reports whether name must be double-quoted: it is
// empty, contains a character other than letters, digits, '_', '*' and '.',
// or has a dot-separated part that starts with a digit but is not all digits
// (1abc would re-read as the number 1 followed by the alias abc). An
// all-digit part stays bare: it is how the parser stores ClickHouse tuple
// element access (d.1). ASCII names use a byte-class fast path.
func identifierNeedsQuoting(name string) bool {
	if name == "" {
		return true
	}
	partStart, digitLed := true, false
	for i := 0; i < len(name); i++ {
		switch identifierByteClass[name[i]] {
		case identifierByteWord:
			if digitLed {
				return true
			}
			partStart = false
		case identifierByteDigit:
			if partStart {
				digitLed = true
			}
			partStart = false
		case identifierByteDot:
			partStart, digitLed = true, false
		case identifierByteDollar:
			if partStart || digitLed {
				return true
			}
		case identifierByteNonASCII:
			return identifierNeedsQuotingRunes(name)
		default:
			return true
		}
	}
	return false
}

// identifierNeedsQuotingRunes is the general rune loop and non-ASCII fallback.
func identifierNeedsQuotingRunes(name string) bool {
	if name == "" {
		return true
	}
	digitLed, partStart := false, true
	for _, r := range name {
		switch {
		case r == '.':
			digitLed, partStart = false, true
			continue
		case r == '$' && !partStart && !digitLed:
			// A later character of a name (Oracle v$session, Snowflake
			// SYSTEM$TYPEOF); never the first.
			continue
		case r != '_' && r != '*' && !unicode.IsLetter(r) && !unicode.IsDigit(r):
			return true
		case partStart:
			digitLed = unicode.IsDigit(r)
		case digitLed && !unicode.IsDigit(r):
			return true
		}
		partStart = false
	}
	return false
}

// writeSafeIdentifier writes name unchanged if it contains only safe
// characters (letters, digits, underscores, dots, *). Otherwise it writes it
// double-quoted with embedded quotes doubled, to prevent SQL identifier
// injection. An empty name is written as "".
func writeSafeIdentifier(buf *bytes.Buffer, name string) {
	if !identifierNeedsQuoting(name) {
		buf.WriteString(name)
		return
	}
	writeQuotedIdentifier(buf, name)
}

// writeOneName is writeSafeIdentifier for a name that is never qualified, so
// a dot in it came from a delimited name.
func writeOneName(buf *bytes.Buffer, name string) {
	if strings.IndexByte(name, '.') >= 0 {
		writeQuotedIdentifier(buf, name)
		return
	}
	writeSafeIdentifier(buf, name)
}

// stringLiteralNeedsEscape reports whether s contains a byte that
// writeEscapedStringLiteral would rewrite: a quote, backslash, NUL, CR, LF,
// Ctrl-Z, or any non-ASCII byte (which goes through the rune loop so invalid
// UTF-8 is replaced with U+FFFD).
func stringLiteralNeedsEscape(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= utf8.RuneSelf, c == '\'', c == '\\', c == 0, c == '\n', c == '\r', c == 0x1a:
			return true
		}
	}
	return false
}

// writeEscapedStringLiteral escapes s for safe inclusion in a single-quoted
// SQL literal, handling characters that can lead to SQL injection.
func writeEscapedStringLiteral(buf *bytes.Buffer, s string) {
	if !stringLiteralNeedsEscape(s) {
		buf.WriteString(s)
		return
	}
	for _, r := range s {
		switch r {
		case '\'':
			buf.WriteString("''")
		case '\\':
			buf.WriteString(`\\`)
		case '\x00':
			// Written as an escape: a raw NUL byte truncates the statement
			// in C-string APIs, and dropping it would change the value.
			buf.WriteString(`\0`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\x1a': // Ctrl-Z (EOF on Windows)
			buf.WriteString(`\Z`)
		default:
			buf.WriteRune(r)
		}
	}
}

// literalText renders a literal's Value as text; string Values are returned
// as-is (no allocation), anything else is formatted with %v.
func literalText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

// writeInt writes n in base 10, byte-identical to fmt's %d.
func writeInt(buf *bytes.Buffer, n int64) {
	var tmp [20]byte
	buf.Write(strconv.AppendInt(tmp[:0], n, 10))
}

// SQL returns the SQL literal representation of this value.
// Strings are single-quoted with proper escaping; NULLs are returned as "NULL";
// booleans are returned in uppercase (TRUE/FALSE); numbers are returned as-is.
func (l *LiteralValue) SQL() string {
	if l == nil {
		return ""
	}
	if l.Value == nil || strings.EqualFold(l.Type, "NULL") {
		return "NULL"
	}
	if l.extras != nil && l.extras.Charset != "" {
		buf := getBuf()
		defer putBuf(buf)
		l.writeSQL(buf)
		return buf.String()
	}
	switch {
	case strings.EqualFold(l.Type, "STRING"):
		return l.stringSQL()
	case strings.EqualFold(l.Type, "BOOLEAN"):
		return strings.ToUpper(literalText(l.Value))
	default:
		return literalText(l.Value)
	}
}

func (l *LiteralValue) writeSQL(buf *bytes.Buffer) {
	if l == nil {
		return
	}
	if l.Value == nil || strings.EqualFold(l.Type, "NULL") {
		buf.WriteString("NULL")
		return
	}
	if cs := l.safeCharset(); cs != "" {
		buf.WriteString(cs)
		buf.WriteByte(' ')
	}
	switch {
	case strings.EqualFold(l.Type, "STRING"):
		l.writeStringSQL(buf)
	case strings.EqualFold(l.Type, "BOOLEAN"):
		buf.WriteString(strings.ToUpper(literalText(l.Value)))
	default:
		buf.WriteString(literalText(l.Value))
	}
}

// SQL returns the identifier name, possibly dotted, with each part
// double-quoted when a bare rendering would not re-parse as the same name
// (see QuoteQualifiedName). Used for round-trip serialization.
func (i *Ident) SQL() string {
	if i == nil {
		return ""
	}
	return QuoteQualifiedName(i.Name)
}

func (i *Ident) writeSQL(buf *bytes.Buffer) {
	if i == nil {
		return
	}
	writeQualifiedName(buf, i.Name)
}

// SQL returns the SQL representation of this binary expression.
// The operator, left, and right sub-expressions are serialized in infix notation.
// NOT-qualified operators (LIKE, ILIKE, SIMILAR TO) are rendered as "x NOT OP y".
// A unary NOT with no right operand (NOT EXISTS) is rendered as "NOT <left>".
func (b *BinaryExpression) SQL() string {
	if b == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	b.writeSQL(buf)
	return buf.String()
}

func (b *BinaryExpression) writeSQL(buf *bytes.Buffer) {
	if b == nil {
		return
	}
	if b.Lambda && b.Extras != nil && b.Extras.LambdaKeyword {
		b.writeLambda(buf)
		return
	}
	op := b.Operator
	if b.CustomOp != nil {
		op = b.CustomOp.String()
	}
	// writeOp writes the operator: a well-formed OPERATOR(schema.op) as is,
	// anything else through writeOperator, which quotes non-operator text.
	writeOp := func() {
		if b.CustomOp != nil && customOperatorIsSafe(b.CustomOp) {
			buf.WriteString(op)
			return
		}
		writeOperator(buf, op)
	}

	// NOT EXISTS (subquery) is parsed as a unary NOT: Operator "NOT" with the
	// EXISTS on the left and no right operand (issue #601). Render it as a
	// prefix NOT, matching UnaryExpression, instead of the infix NOT form.
	if b.Right == nil && strings.EqualFold(op, "NOT") {
		buf.WriteString("NOT ")
		writeBinaryOperand(buf, b, b.Left, false)
		return
	}

	// Handle IS NULL / IS NOT NULL (right side is NULL literal).
	// The parser stores the operator as "IS NULL" and uses the Not flag to
	// disambiguate `IS NOT NULL`, so honour it here to avoid dropping NOT.
	if strings.EqualFold(op, "IS NULL") {
		writeBinaryOperand(buf, b, b.Left, false)
		if b.PostfixNull {
			if b.Extras != nil && b.Extras.SpacedNotNull {
				buf.WriteString(" NOT NULL")
				return
			}
			if b.Not {
				buf.WriteString(" NOTNULL")
			} else {
				buf.WriteString(" ISNULL")
			}
			return
		}
		if b.Not {
			buf.WriteString(" IS NOT NULL")
		} else {
			buf.WriteString(" IS NULL")
		}
		return
	}

	// Handle special operators like LIKE, ILIKE, SIMILAR TO
	if b.Not {
		canon, ok := notQualifiedOperator(op)
		if !ok && b.NotInline {
			// Snowflake x NOT LIKE ANY (...), as written.
			canon, ok = strings.ToUpper(op), true
		}
		if ok {
			writeBinaryOperand(buf, b, b.Left, false)
			buf.WriteString(" NOT ")
			buf.WriteString(canon)
			buf.WriteByte(' ')
			writeBinaryOperand(buf, b, b.Right, true)
			writeEscape(buf, b.extrasRO().Escape)
			return
		}
		buf.WriteString("NOT (")
		writeBinaryOperand(buf, b, b.Left, false)
		buf.WriteByte(' ')
		writeOp()
		buf.WriteByte(' ')
		writeBinaryOperand(buf, b, b.Right, true)
		buf.WriteByte(')')
		return
	}

	writeBinaryOperand(buf, b, b.Left, false)
	buf.WriteByte(' ')
	if b.PipesOr && b.CustomOp == nil && strings.EqualFold(op, "OR") {
		// Keep the source spelling of a MySQL / MariaDB || OR (#781).
		buf.WriteString("||")
	} else if b.AmpAnd && b.CustomOp == nil && strings.EqualFold(op, "AND") {
		buf.WriteString("&&")
	} else {
		writeOp()
	}
	buf.WriteByte(' ')
	writeBinaryOperand(buf, b, b.Right, true)
	writeEscape(buf, b.extrasRO().Escape)
}

// notQualifiedOperator reports whether op (case-insensitively) is one of the
// operators rendered as "x NOT OP y", returning its upper-case spelling.
func notQualifiedOperator(op string) (string, bool) {
	switch {
	case strings.EqualFold(op, "LIKE"):
		return "LIKE", true
	case strings.EqualFold(op, "ILIKE"):
		return "ILIKE", true
	case strings.EqualFold(op, "SIMILAR TO"):
		return "SIMILAR TO", true
	case strings.EqualFold(op, "REGEXP"):
		return "REGEXP", true
	case strings.EqualFold(op, "RLIKE"):
		return "RLIKE", true
	case strings.EqualFold(op, "GLOB"):
		return "GLOB", true
	case strings.EqualFold(op, "MATCH"):
		return "MATCH", true
	case strings.EqualFold(op, "SOUNDS LIKE"):
		return "SOUNDS LIKE", true
	}
	return "", false
}

// SQL returns the SQL representation of this unary expression.
// Prefix operators (NOT, +, -, etc.) are prepended; the PostgreSQL
// postfix factorial operator (!) is appended.
func (u *UnaryExpression) SQL() string {
	if u == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	u.writeSQL(buf)
	return buf.String()
}

func (u *UnaryExpression) writeSQL(buf *bytes.Buffer) {
	if u == nil {
		return
	}
	switch u.Operator {
	case Not:
		buf.WriteString("NOT ")
		writeUnaryOperand(buf, u)
	case PGPostfixFactorial:
		writeUnaryOperand(buf, u)
		// "!!" is another operator: 3! ! keeps its space.
		if b := buf.Bytes(); len(b) > 0 && b[len(b)-1] == '!' {
			buf.WriteByte(' ')
		}
		buf.WriteByte('!')
	case Plus:
		buf.WriteByte('+')
		if unarySignNeedsSpace(u.Expr) {
			buf.WriteByte(' ')
		}
		writeUnaryOperand(buf, u)
	case Minus:
		buf.WriteByte('-')
		if unarySignNeedsSpace(u.Expr) {
			buf.WriteByte(' ')
		}
		start := buf.Len()
		writeUnaryOperand(buf, u)
		// "--" starts a line comment: separate a nested unary minus or a
		// negative literal from this operator ("- -1", not "--1").
		if b := buf.Bytes(); len(b) > start && b[start] == '-' {
			operand := append([]byte(nil), b[start:]...)
			buf.Truncate(start)
			buf.WriteByte(' ')
			buf.Write(operand)
		}
	case Prior:
		buf.WriteString("PRIOR ")
		writeUnaryOperand(buf, u)
	case MySQLBinary:
		buf.WriteString("BINARY ")
		writeUnaryOperand(buf, u)
	case PGAbs:
		// Always separate "@" from its operand: "@a", "@t.a" and "@abs(a)"
		// read as a placeholder or variable, and "@-5" as the operator "@-".
		buf.WriteString("@ ")
		writeUnaryOperand(buf, u)
	default:
		buf.WriteString(u.Operator.String())
		start := buf.Len()
		writeUnaryOperand(buf, u)
		// A symbolic prefix operator followed by an operand that starts with
		// an operator character would read as one longer operator ("@-5" is
		// the operator "@-"): keep them apart.
		if b := buf.Bytes(); len(b) > start && isSymbolicOperator(u.Operator) && strings.IndexByte("+-*/<>=~!@#%^&|?`", b[start]) >= 0 {
			operand := append([]byte(nil), b[start:]...)
			buf.Truncate(start)
			buf.WriteByte(' ')
			buf.Write(operand)
		}
	}
}

// isSymbolicOperator reports whether op is written with operator characters
// only (~, |/, ||/, !!, @, !), as opposed to a keyword.
func isSymbolicOperator(op UnaryOperator) bool {
	switch op {
	case PGBitwiseNot, PGSquareRoot, PGCubeRoot, PGPrefixFactorial, PGAbs, BangNot:
		return true
	}
	return false
}

// SQL returns the SQL representation of this aliased expression in the form
// "expr AS alias".
func (a *AliasedExpression) SQL() string {
	if a == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *AliasedExpression) writeSQL(buf *bytes.Buffer) {
	if a == nil {
		return
	}
	if a.AliasEquals {
		writeNameQ(buf, a.Alias, a.AliasQuote)
		buf.WriteString(" = ")
		writeExpr(buf, a.Expr)
		return
	}
	if a.AliasFirst {
		writeNameQ(buf, a.Alias, a.AliasQuote)
		buf.WriteString(": ")
		writeExpr(buf, a.Expr)
		return
	}
	writeExpr(buf, a.Expr)
	if a.AliasBare {
		buf.WriteByte(' ')
	} else {
		buf.WriteString(" AS ")
	}
	if a.AliasLiteral != nil {
		a.AliasLiteral.writeSQL(buf)
		return
	}
	writeNameQ(buf, a.Alias, a.AliasQuote)
}

// SQL returns the SQL representation of this CAST expression in the form
// "CAST(expr AS type)".
func (c *CastExpression) SQL() string {
	if c == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	c.writeSQL(buf)
	return buf.String()
}

func (c *CastExpression) writeSQL(buf *bytes.Buffer) {
	if c == nil {
		return
	}
	if c.DoubleColon && !c.Try && !c.Safe && !c.TypeAsString {
		if castOperandNeedsParens(c.Expr) {
			buf.WriteByte('(')
			writeExpr(buf, c.Expr)
			buf.WriteByte(')')
		} else {
			writeExpr(buf, c.Expr)
		}
		buf.WriteString("::")
		writeDataType(buf, c.Type)
		if c.Interval != nil {
			c.Interval.writeSQL(buf)
		}
		return
	}
	if c.Try {
		buf.WriteString("TRY_CAST(")
	} else if c.Safe {
		buf.WriteString("SAFE_CAST(")
	} else {
		buf.WriteString("CAST(")
	}
	writeExpr(buf, c.Expr)
	if c.TypeAsString {
		buf.WriteString(", ")
		writeStringLiteral(buf, c.Type)
	} else {
		buf.WriteString(" AS ")
		writeDataType(buf, c.Type)
		if c.Charset != nil {
			if c.CharsetShort {
				buf.WriteString(" CHARSET ")
			} else {
				buf.WriteString(" CHARACTER SET ")
			}
			c.Charset.writeSQL(buf)
		}
		if c.Interval != nil {
			c.Interval.writeSQL(buf)
		}
		if c.Array {
			buf.WriteString(" ARRAY")
		}
		switch c.ObjectFields {
		case CastRenameFields:
			buf.WriteString(" RENAME FIELDS")
		case CastAddFields:
			buf.WriteString(" ADD FIELDS")
		}
		if c.ConversionDefault != nil {
			buf.WriteString(" DEFAULT ")
			writeExpr(buf, c.ConversionDefault)
			buf.WriteString(" ON CONVERSION ERROR")
		}
		if c.Format != nil {
			buf.WriteString(" FORMAT ")
			writeExpr(buf, c.Format)
		}
	}
	buf.WriteByte(')')
}

// castOperandNeedsParens reports whether e binds less tightly than a postfix
// "::" cast and must be parenthesized in front of it. The parser keeps the
// source parentheses of such operands, so this only matters for built trees.
func castOperandNeedsParens(e Expression) bool {
	switch e.(type) {
	case *BinaryExpression, *UnaryExpression, *BetweenExpression, *InExpression,
		*AnyExpression, *AllExpression, *ExistsExpression, *AliasedExpression,
		*IntervalExpression:
		return true
	}
	return false
}

// SQL returns the SQL representation of this CASE expression including all
// WHEN/THEN clauses and an optional ELSE clause.
func (c *CaseExpression) SQL() string {
	if c == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	c.writeSQL(buf)
	return buf.String()
}

func (c *CaseExpression) writeSQL(buf *bytes.Buffer) {
	if c == nil {
		return
	}
	buf.WriteString("CASE")
	if c.Value != nil {
		buf.WriteByte(' ')
		writeExpr(buf, c.Value)
	}
	for i := range c.WhenClauses {
		buf.WriteByte(' ')
		c.WhenClauses[i].writeSQL(buf)
	}
	if c.ElseClause != nil {
		buf.WriteString(" ELSE ")
		writeExpr(buf, c.ElseClause)
	}
	buf.WriteString(" END")
}

// SQL returns the SQL representation of this WHEN clause in the form
// "WHEN condition THEN result".
func (w *WhenClause) SQL() string {
	if w == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	w.writeSQL(buf)
	return buf.String()
}

func (w *WhenClause) writeSQL(buf *bytes.Buffer) {
	if w == nil {
		return
	}
	buf.WriteString("WHEN ")
	writeExpr(buf, w.Condition)
	buf.WriteString(" THEN ")
	writeExpr(buf, w.Result)
}

// SQL returns the SQL representation of this BETWEEN expression.
// The NOT modifier is included when BetweenExpression.Not is true.
func (b *BetweenExpression) SQL() string {
	if b == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	b.writeSQL(buf)
	return buf.String()
}

func (b *BetweenExpression) writeSQL(buf *bytes.Buffer) {
	if b == nil {
		return
	}
	writeExpr(buf, b.Expr)
	if b.Not {
		buf.WriteString(" NOT BETWEEN ")
	} else {
		buf.WriteString(" BETWEEN ")
	}
	switch strings.ToUpper(b.Symmetry) {
	case "SYMMETRIC":
		buf.WriteString("SYMMETRIC ")
	case "ASYMMETRIC":
		buf.WriteString("ASYMMETRIC ")
	}
	writeExpr(buf, b.Lower)
	buf.WriteString(" AND ")
	writeExpr(buf, b.Upper)
}

// SQL returns the SQL representation of this IN expression.
// The NOT modifier is included when InExpression.Not is true.
// Supports both value lists "x IN (1, 2, 3)" and subqueries "x IN (SELECT ...)".
func (i *InExpression) SQL() string {
	if i == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	i.writeSQL(buf)
	return buf.String()
}

func (i *InExpression) writeSQL(buf *bytes.Buffer) {
	if i == nil {
		return
	}
	writeExpr(buf, i.Expr)
	buf.WriteString(inKeywords(i.Global, i.Not))
	if i.Bare && i.Subquery == nil {
		buf.WriteByte(' ')
		writeExprList(buf, i.List)
		return
	}
	buf.WriteString(" (")
	if i.Subquery != nil {
		writeStmt(buf, i.Subquery)
	} else {
		writeExprList(buf, i.List)
	}
	buf.WriteByte(')')
}

// SQL returns the SQL representation of this EXISTS expression as "EXISTS (subquery)".
func (e *ExistsExpression) SQL() string {
	if e == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	e.writeSQL(buf)
	return buf.String()
}

func (e *ExistsExpression) writeSQL(buf *bytes.Buffer) {
	if e == nil {
		return
	}
	buf.WriteString("EXISTS (")
	writeStmt(buf, e.Subquery)
	buf.WriteByte(')')
}

// SQL returns the SQL representation of this scalar subquery as "(SELECT ...)".
func (s *SubqueryExpression) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf)
	return buf.String()
}

func (s *SubqueryExpression) writeSQL(buf *bytes.Buffer) {
	if s == nil {
		return
	}
	if s.Bare {
		writeStmt(buf, s.Subquery)
		return
	}
	buf.WriteByte('(')
	writeStmt(buf, s.Subquery)
	buf.WriteByte(')')
}

// SQL returns the parenthesized expression as "(expr)". The parentheses are
// preserved so that AND/OR grouping survives a round-trip (see #519).
func (p *ParenthesizedExpression) SQL() string {
	if p == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	p.writeSQL(buf)
	return buf.String()
}

func (p *ParenthesizedExpression) writeSQL(buf *bytes.Buffer) {
	if p == nil {
		return
	}
	buf.WriteByte('(')
	writeExpr(buf, p.Expr)
	buf.WriteByte(')')
}

// SQL returns the SQL representation of this ANY expression as "expr op ANY (subquery)".
func (a *AnyExpression) SQL() string {
	if a == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *AnyExpression) writeSQL(buf *bytes.Buffer) {
	if a == nil {
		return
	}
	writeExpr(buf, a.Expr)
	buf.WriteByte(' ')
	writeOperator(buf, a.Operator)
	buf.WriteString(" ANY (")
	writeStmt(buf, a.Subquery)
	buf.WriteByte(')')
}

// SQL returns the SQL representation of this ALL expression as "expr op ALL (subquery)".
func (a *AllExpression) SQL() string {
	if a == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *AllExpression) writeSQL(buf *bytes.Buffer) {
	if a == nil {
		return
	}
	writeExpr(buf, a.Expr)
	buf.WriteByte(' ')
	writeOperator(buf, a.Operator)
	buf.WriteString(" ALL (")
	writeStmt(buf, a.Subquery)
	buf.WriteByte(')')
}

// SQL returns the SQL representation of this function call including arguments,
// optional DISTINCT modifier, ORDER BY clause (for aggregates like STRING_AGG),
// IGNORE/RESPECT NULLS null treatment, WITHIN GROUP (for ordered-set
// aggregates), FILTER (WHERE ...) clause, and OVER (...) window specification.
func (f *FunctionCall) SQL() string {
	if f == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	f.writeSQL(buf)
	return buf.String()
}

func (f *FunctionCall) writeSQL(buf *bytes.Buffer) {
	f.writeSQLWithLink(buf, nil)
}

// writeSQLWithLink is writeSQL for a table function that carries an Oracle
// database link (FROM pkg.f@remote_db(1)): the "@link" of t, when it has one,
// is written between the name and the argument list.
func (f *FunctionCall) writeSQLWithLink(buf *bytes.Buffer, t *TableReference) {
	if f == nil {
		return
	}
	if f.Extras != nil && f.Extras.Approximate {
		buf.WriteString("APPROXIMATE ")
	}
	if f.Extras != nil && f.Extras.BareName && f.NameQuote == 0 && isBareNameChars(f.Name, false) {
		buf.WriteString(f.Name)
	} else {
		writeFunctionNameDots(buf, f.Name, f.NameQuote, f.dots)
	}
	if t != nil {
		writeTableRefNameSuffix(buf, t)
	}
	if f.Extras != nil && f.Extras.DBLink != "" {
		buf.WriteByte('@')
		writeQualifiedName(buf, f.Extras.DBLink)
	}
	if f.Extras != nil && f.Extras.TypeArgs != "" {
		buf.WriteString(f.Extras.TypeArgs)
	}
	if f.Parameters != nil {
		// ClickHouse parametric aggregates: quantile(0.5)(x).
		// Parameters are rendered in their own parenthesis group before args.
		buf.WriteByte('(')
		writeExprList(buf, f.Parameters)
		buf.WriteByte(')')
	}
	buf.WriteByte('(')
	if f.Distinct {
		buf.WriteString("DISTINCT ")
		if f.Extras != nil && f.Extras.All {
			buf.WriteString("ALL ")
		}
	} else if f.Extras != nil && f.Extras.All {
		buf.WriteString("ALL ")
	}
	writeFunctionArgs(buf, f.Arguments)
	if f.Extras != nil {
		if t := NullTreatmentText(f.Extras.NullsInside); t != "" && !f.Extras.NullsAfterOrder {
			buf.WriteByte(' ')
			buf.WriteString(t)
		}
		if f.Extras.Having != nil && (f.Extras.HavingKind == "MAX" || f.Extras.HavingKind == "MIN") {
			buf.WriteString(" HAVING ")
			buf.WriteString(f.Extras.HavingKind)
			buf.WriteByte(' ')
			writeExpr(buf, f.Extras.Having)
		}
	}
	if len(f.OrderBy) > 0 {
		buf.WriteString(" ORDER BY ")
		writeOrderBy(buf, f.OrderBy)
	}
	if f.Extras != nil && f.Extras.NullsAfterOrder {
		if t := NullTreatmentText(f.Extras.NullsInside); t != "" {
			buf.WriteByte(' ')
			buf.WriteString(t)
		}
	}
	if f.Extras != nil {
		f.Extras.JSONClauses.writeSQL(buf)
	}
	if f.extrasRO().Separator != nil {
		buf.WriteString(" SEPARATOR ")
		f.extrasRO().Separator.writeSQL(buf)
	}
	if f.Extras != nil && f.Extras.Limit != nil {
		buf.WriteString(" LIMIT ")
		if f.Extras.Offset != nil && f.Extras.LimitComma {
			writeExpr(buf, f.Extras.Offset)
			buf.WriteString(", ")
		}
		writeExpr(buf, f.Extras.Limit)
		if f.Extras.Offset != nil && !f.Extras.LimitComma {
			buf.WriteString(" OFFSET ")
			writeExpr(buf, f.Extras.Offset)
		}
	}
	buf.WriteByte(')')
	if f.Extras != nil && f.Extras.OpenXMLTable != nil {
		buf.WriteString(" WITH (")
		writeExpr(buf, f.Extras.OpenXMLTable)
		buf.WriteByte(')')
	} else if f.Extras != nil && len(f.Extras.OpenXML) > 0 {
		writeOpenXML(buf, f.Extras.OpenXML)
	}
	if x := f.Extras; x != nil {
		x.Keep.writeSQL(buf)
		if x.NthValueFrom != NthValueDefault {
			buf.WriteByte(' ')
			buf.WriteString(x.NthValueFrom.String())
		}
	}
	// NullTreatment is IGNORE NULLS or RESPECT NULLS; anything else can only
	// come from a hand-built AST and is dropped rather than written raw.
	if NullTreatmentText(f.NullTreatment) != "" {
		buf.WriteByte(' ')
		buf.WriteString(f.NullTreatment)
	}
	if len(f.WithinGroup) > 0 {
		buf.WriteString(" WITHIN GROUP (ORDER BY ")
		writeOrderBy(buf, f.WithinGroup)
		buf.WriteByte(')')
	}
	if f.Filter != nil {
		buf.WriteString(" FILTER (")
		if !f.extrasRO().FilterBare {
			buf.WriteString("WHERE ")
		}
		writeExpr(buf, f.Filter)
		buf.WriteByte(')')
	}
	if o := f.Over; o != nil {
		if o.Name != "" && o.BaseWindow == "" && len(o.PartitionBy) == 0 && len(o.OrderBy) == 0 && o.FrameClause == nil {
			// Bare named-window reference: OVER w.
			buf.WriteString(" OVER ")
			writeNameQ(buf, o.Name, o.NameQuote)
		} else {
			// Hand-built specs may carry the referenced window in Name alongside
			// other parts; render it as the base window, as before.
			base, baseQuote := o.BaseWindow, o.BaseWindowQuote
			if base == "" {
				base, baseQuote = o.Name, o.NameQuote
			}
			buf.WriteString(" OVER (")
			writeWindowSpec(buf, base, baseQuote, o)
			buf.WriteByte(')')
		}
	}
}

// SQL returns "name => value" for a named function argument.
func (n *NamedArgument) SQL() string {
	if n == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	n.writeSQL(buf)
	return buf.String()
}

func (n *NamedArgument) writeSQL(buf *bytes.Buffer) {
	if n == nil {
		return
	}
	if n.Bare && n.Name != "" {
		buf.WriteString(n.Name)
	} else {
		writeOneName(buf, n.Name)
	}
	if n.Equals {
		buf.WriteString(" = ")
	} else if n.ColonEquals {
		buf.WriteString(" := ")
	} else {
		buf.WriteString(" => ")
	}
	writeExpr(buf, n.Value)
}

// SQL returns "EXTRACT(field FROM source)" as a SQL string.
func (e *ExtractExpression) SQL() string {
	if e == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	e.writeSQL(buf)
	return buf.String()
}

func (e *ExtractExpression) writeSQL(buf *bytes.Buffer) {
	if e == nil {
		return
	}
	buf.WriteString("EXTRACT(")
	if e.Field != "" && !isBareNameChars(e.Field, false) {
		writeQuotedIdentifier(buf, e.Field)
	} else {
		buf.WriteString(e.Field)
	}
	if day := keywordOneOf(e.Weekday, []string{"SUNDAY", "MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY"}); day != "" {
		buf.WriteByte('(')
		buf.WriteString(day)
		buf.WriteByte(')')
	}
	buf.WriteString(" FROM ")
	writeExpr(buf, e.Source)
	buf.WriteByte(')')
}

// SQL returns "POSITION(substr IN str)" as a SQL string.
func (p *PositionExpression) SQL() string {
	if p == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	p.writeSQL(buf)
	return buf.String()
}

func (p *PositionExpression) writeSQL(buf *bytes.Buffer) {
	if p == nil {
		return
	}
	buf.WriteString("POSITION(")
	writeExpr(buf, p.Substr)
	buf.WriteString(" IN ")
	writeExpr(buf, p.Str)
	buf.WriteByte(')')
}

// SQL returns the SQL representation of this SUBSTRING expression.
// With a length: "SUBSTRING(str FROM start FOR length)".
// Without a length: "SUBSTRING(str FROM start)".
func (s *SubstringExpression) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf)
	return buf.String()
}

func (s *SubstringExpression) writeSQL(buf *bytes.Buffer) {
	if s == nil {
		return
	}
	buf.WriteString("SUBSTRING(")
	writeExpr(buf, s.Str)
	buf.WriteString(" FROM ")
	writeExpr(buf, s.Start)
	if s.Length != nil {
		buf.WriteString(" FOR ")
		writeExpr(buf, s.Length)
	}
	buf.WriteByte(')')
}

// SQL returns the SQL representation of this interval as "INTERVAL 'value'",
// with the value escaped as a string literal, followed by the interval
// qualifier when present ("INTERVAL '1' DAY").
func (i *IntervalExpression) SQL() string {
	if i == nil {
		return ""
	}
	if i.Precision == "" && i.YearPrecision == nil && i.ValueExpr == nil && !stringLiteralNeedsEscape(i.Value) && (i.Qualifier == "" || IntervalQualifierText(i.Qualifier) != "") {
		if i.Qualifier != "" {
			return "INTERVAL '" + i.Value + "' " + i.Qualifier
		}
		return "INTERVAL '" + i.Value + "'"
	}
	buf := getBuf()
	defer putBuf(buf)
	i.writeSQL(buf)
	return buf.String()
}

func (i *IntervalExpression) writeSQL(buf *bytes.Buffer) {
	if i == nil {
		return
	}
	buf.WriteString("INTERVAL")
	if i.Qualifier == "" && isDigits(i.Precision) {
		buf.WriteString("(" + i.Precision + ")")
	}
	buf.WriteByte(' ')
	if i.ValueExpr != nil {
		writeExpr(buf, i.ValueExpr)
		if i.Unit != "" {
			writeIntervalUnit(buf, i.Unit)
		}
		return
	}
	writeStringLiteral(buf, i.Value)
	if i.YearPrecision != nil {
		fmt.Fprintf(buf, " YEAR(%d)", *i.YearPrecision)
		if i.Qualifier == "YEAR TO MONTH" {
			buf.WriteString(" TO MONTH")
		}
		return
	}
	// The qualifier is a known interval qualifier (DAY, YEAR TO MONTH, see
	// IntervalQualifierText); anything else can only come from a hand-built
	// AST and is dropped rather than written raw.
	if IntervalQualifierText(i.Qualifier) != "" {
		buf.WriteByte(' ')
		buf.WriteString(i.Qualifier)
		writeIntervalSecondPrecision(buf, i.Qualifier, i.Precision)
	}
}

// SQL returns the SQL representation of this list expression as a
// comma-separated parenthesized list: "(v1, v2, v3)".
func (l *ListExpression) SQL() string {
	if l == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	l.writeSQL(buf)
	return buf.String()
}

func (l *ListExpression) writeSQL(buf *bytes.Buffer) {
	if l == nil {
		return
	}
	writeExprList(buf, l.Values)
}

// SQL returns the SQL representation of this tuple expression as a
// parenthesized comma-separated list: "(v1, v2, v3)".
func (t *TupleExpression) SQL() string {
	if t == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	t.writeSQL(buf)
	return buf.String()
}

func (t *TupleExpression) writeSQL(buf *bytes.Buffer) {
	if t == nil {
		return
	}
	buf.WriteByte('(')
	writeExprList(buf, t.Expressions)
	if t.Single && len(t.Expressions) == 1 || t.TrailingComma && len(t.Expressions) > 1 {
		buf.WriteByte(',')
	}
	buf.WriteByte(')')
}

// SQL returns the SQL representation of this ARRAY constructor.
// From a subquery: "ARRAY(SELECT ...)".
// From an element list: "ARRAY[e1, e2, e3]".
func (a *ArrayConstructorExpression) SQL() string {
	if a == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *ArrayConstructorExpression) writeSQL(buf *bytes.Buffer) {
	if a == nil {
		return
	}
	if a.Subquery != nil {
		buf.WriteString("ARRAY(")
		writeStmt(buf, a.Subquery)
		buf.WriteByte(')')
		return
	}
	if a.Query != nil {
		buf.WriteString("ARRAY(")
		writeStmt(buf, a.Query)
		buf.WriteByte(')')
		return
	}
	if a.Bracket {
		buf.WriteByte('[')
	} else {
		buf.WriteString("ARRAY")
		buf.WriteString(a.TypeArgs)
		buf.WriteByte('[')
	}
	writeExprList(buf, a.Elements)
	buf.WriteByte(']')
}

// SQL returns the SQL representation of this array subscript expression,
// e.g. "arr[1]" or "matrix[i][j]" for multi-dimensional subscripts.
func (a *ArraySubscriptExpression) SQL() string {
	if a == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *ArraySubscriptExpression) writeSQL(buf *bytes.Buffer) {
	if a == nil {
		return
	}
	writeExpr(buf, a.Array)
	for _, idx := range a.Indices {
		buf.WriteByte('[')
		writeExpr(buf, idx)
		buf.WriteByte(']')
	}
}

// SQL returns the SQL representation of this array slice expression,
// e.g. "arr[1:3]", "arr[2:]", "arr[:5]", or "arr[:]".
func (a *ArraySliceExpression) SQL() string {
	if a == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *ArraySliceExpression) writeSQL(buf *bytes.Buffer) {
	if a == nil {
		return
	}
	writeExpr(buf, a.Array)
	buf.WriteByte('[')
	writeExpr(buf, a.Start)
	buf.WriteByte(':')
	if a.End == nil {
		if a.OpenEnd {
			buf.WriteByte('-')
		} else if a.Step != nil {
			// Adjacent colons would be read as the cast operator.
			buf.WriteByte(' ')
		}
	}
	writeExpr(buf, a.End)
	if a.Step != nil {
		buf.WriteByte(':')
		writeExpr(buf, a.Step)
	}
	buf.WriteByte(']')
}

// GROUP BY advanced expressions

// SQL returns the SQL representation of this ROLLUP expression as
// "ROLLUP(col1, col2, ...)".
func (r *RollupExpression) SQL() string {
	if r == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	r.writeSQL(buf)
	return buf.String()
}

func (r *RollupExpression) writeSQL(buf *bytes.Buffer) {
	if r == nil {
		return
	}
	buf.WriteString("ROLLUP(")
	writeExprList(buf, r.Expressions)
	buf.WriteByte(')')
}

// SQL returns the SQL representation of this CUBE expression as
// "CUBE(col1, col2, ...)".
func (c *CubeExpression) SQL() string {
	if c == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	c.writeSQL(buf)
	return buf.String()
}

func (c *CubeExpression) writeSQL(buf *bytes.Buffer) {
	if c == nil {
		return
	}
	buf.WriteString("CUBE(")
	writeExprList(buf, c.Expressions)
	buf.WriteByte(')')
}

// SQL returns the SQL representation of this GROUPING SETS expression as
// "GROUPING SETS((a, b), (a), ())".
func (g *GroupingSetsExpression) SQL() string {
	if g == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	g.writeSQL(buf)
	return buf.String()
}

func (g *GroupingSetsExpression) writeSQL(buf *bytes.Buffer) {
	if g == nil {
		return
	}
	buf.WriteString("GROUPING SETS(")
	for i, set := range g.Sets {
		if i > 0 {
			buf.WriteString(", ")
		}
		if len(set) == 1 {
			switch set[0].(type) {
			case *RollupExpression, *CubeExpression, *GroupingSetsExpression:
				writeExpr(buf, set[0])
				continue
			}
		}
		buf.WriteByte('(')
		writeExprList(buf, set)
		buf.WriteByte(')')
	}
	buf.WriteByte(')')
}

// ============================================================
// Statements
// ============================================================

// SQL returns the full SQL string for this SELECT statement, including all
// clauses: WITH, DISTINCT ON/DISTINCT, SELECT list, FROM, JOIN, WHERE,
// GROUP BY, HAVING, WINDOW, ORDER BY, LIMIT, OFFSET, FETCH, and FOR.
// This enables round-trip serialization of parsed queries.
func (s *SelectStatement) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf)
	return buf.String()
}

// writeFromClause writes the FROM clause of s with its joins.
func (s *SelectStatement) writeFromClause(buf *bytes.Buffer) {
	if s.duckDB().TableWord {
		buf.WriteString("TABLE ")
	} else {
		buf.WriteString("FROM ")
	}
	writeOpenParens(buf, s.Joins)
	writeTableRefList(buf, s.From)
	if arrays := s.extrasRO().InterleavedArrayJoins(); len(arrays) > 0 {
		s.writeInterleavedJoins(buf, arrays)
		return
	}
	for i := range s.Joins {
		if !s.Joins[i].Comma {
			buf.WriteByte(' ')
		}
		writeJoin(buf, &s.Joins[i])
	}
}

func (s *SelectStatement) writeSQL(buf *bytes.Buffer) {
	if s == nil {
		return
	}

	x := s.extrasRO()
	withFirst := x.WithBeforeParens && s.With != nil
	if withFirst {
		// WITH c AS (...) (SELECT ...)
		s.With.writeSQL(buf)
		buf.WriteByte(' ')
	}
	writeRepeated(buf, '(', x.OuterParens+x.Parens)
	if s.With != nil && !withFirst {
		s.With.writeSQL(buf)
		buf.WriteByte(' ')
	}

	duck := s.duckDB()
	if s.FromFirst && len(s.From) > 0 {
		s.writeFromClause(buf)
		if !duck.NoSelect {
			buf.WriteByte(' ')
		}
	}
	if !duck.NoSelect {
		s.writeSelectClause(buf, x)
	}

	if x.Into != nil && !x.Into.Trailing {
		writeSelectInto(buf, x.Into)
	}

	if !s.FromFirst && len(s.From) > 0 {
		buf.WriteByte(' ')
		s.writeFromClause(buf)
	}

	// ClickHouse writes SAMPLE with the table expression, before ARRAY JOIN.
	if sample := s.Sample.SQL(); sample != "" {
		buf.WriteByte(' ')
		buf.WriteString(sample)
	}

	if s.ArrayJoin != nil {
		buf.WriteByte(' ')
		s.ArrayJoin.writeSQL(buf)
	}

	if s.PrewhereClause != nil {
		buf.WriteString(" PREWHERE ")
		writeExpr(buf, s.PrewhereClause)
	}

	if s.Where != nil {
		buf.WriteString(" WHERE ")
		writeExpr(buf, s.Where)
	}

	// START WITH / CONNECT BY come between WHERE and GROUP BY.
	startAfter := s.ConnectBy != nil && s.ConnectBy.StartWithAfter
	if s.StartWith != nil && !startAfter {
		buf.WriteString(" START WITH ")
		writeExpr(buf, s.StartWith)
	}
	if s.ConnectBy != nil {
		buf.WriteByte(' ')
		buf.WriteString(s.ConnectBy.ToSQL())
	}
	if s.StartWith != nil && startAfter {
		buf.WriteString(" START WITH ")
		writeExpr(buf, s.StartWith)
	}

	writeGroupBy(buf, s)

	if s.Having != nil {
		buf.WriteString(" HAVING ")
		writeExpr(buf, s.Having)
	}

	if duck.WindowFirst {
		s.writeWindowClause(buf)
	}

	if s.Qualify != nil {
		buf.WriteString(" QUALIFY ")
		writeExpr(buf, s.Qualify)
	}

	if duck.Sample != nil {
		writeUsingSample(buf, duck.Sample, identityKeyword)
	}

	if s.Extras != nil && s.Extras.Model != nil && s.Extras.Model.Text != "" {
		buf.WriteByte(' ')
		buf.WriteString(s.Extras.Model.SQL())
	}

	if !duck.WindowFirst {
		s.writeWindowClause(buf)
	}

	// (SELECT ...) ORDER BY x: the clauses below follow the parentheses.
	writeRepeated(buf, ')', x.Parens)

	if len(s.OrderBy) > 0 {
		if s.extrasRO().OrderSiblings {
			buf.WriteString(" ORDER SIBLINGS BY ")
		} else {
			buf.WriteString(" ORDER BY ")
		}
		writeOrderBy(buf, s.OrderBy)
	}
	writeInterpolate(buf, x.Interpolate)

	writeLimitOffset(buf, s)

	if s.Fetch != nil {
		writeFetch(buf, s.Fetch)
	}

	if x.Into != nil && x.Into.Trailing {
		writeSelectInto(buf, x.Into)
	}

	if s.For != nil {
		writeFor(buf, s.For)
	}

	writeForOutput(buf, x.ForOutput)

	if s.Privacy == NoPrivacyMode && len(s.Settings) > 0 {
		buf.WriteString(" SETTINGS ")
		writeQuerySettings(buf, s.Settings)
	}

	writeQueryHints(buf, x.QueryHints)
	writeFormat(buf, x.OutputFormat)
	writeRepeated(buf, ')', x.OuterParens)
}

// writeWindowClause writes the WINDOW clause.
func (s *SelectStatement) writeWindowClause(buf *bytes.Buffer) {
	if len(s.Windows) > 0 {
		buf.WriteString(" WINDOW ")
		for i := range s.Windows {
			if i > 0 {
				buf.WriteString(", ")
			}
			writeNameQ(buf, s.Windows[i].Name, s.Windows[i].NameQuote)
			buf.WriteString(" AS (")
			writeWindowSpec(buf, s.Windows[i].BaseWindow, s.Windows[i].BaseWindowQuote, &s.Windows[i])
			buf.WriteByte(')')
		}
	}
}

// writeSelectClause writes SELECT [DISTINCT] and the select list.
func (s *SelectStatement) writeSelectClause(buf *bytes.Buffer, x *SelectExtras) {
	if len(s.Columns) == 0 && s.Pos.Line != 0 {
		buf.WriteString("SELECT")
		if x.DistinctWord == SelectAllRows {
			buf.WriteString(" ALL")
		}
		return
	}
	buf.WriteString("SELECT ")
	if mode := s.Privacy.String(); mode != "" {
		buf.WriteString("WITH ")
		buf.WriteString(mode)
		if len(s.Settings) > 0 {
			buf.WriteString(" OPTIONS (")
			writeQuerySettings(buf, s.Settings)
			buf.WriteByte(')')
		}
		buf.WriteByte(' ')
	}
	if len(s.DistinctOnColumns) > 0 {
		buf.WriteString("DISTINCT ON (")
		writeExprList(buf, s.DistinctOnColumns)
		buf.WriteString(") ")
	} else if s.Distinct {
		buf.WriteString(DistinctKeyword(s))
		buf.WriteByte(' ')
	}
	writeSelectModifiers(buf, x.SelectModifiers)
	if t := SelectAsText(x.SelectAs); t != "" {
		buf.WriteString(t)
		buf.WriteByte(' ')
	}
	writeTop(buf, s.Top)

	writeExprList(buf, s.Columns)
}

// SQL returns the full SQL string for this INSERT statement, including the
// optional WITH clause, column list, OUTPUT clause (SQL Server), VALUES rows or
// SELECT subquery, ON CONFLICT or ON DUPLICATE KEY UPDATE clause, and RETURNING
// clause.
func (i *InsertStatement) SQL() string {
	if i == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	i.writeSQL(buf)
	return buf.String()
}

// isSetForm reports whether the statement can be rendered in the MySQL
// INSERT ... SET form recorded by SetSyntax.
func (i *InsertStatement) isSetForm() bool {
	return i.SetSyntax && i.Query == nil && (i.Extras == nil || i.Extras.Exec == nil) && len(i.Columns) > 0 &&
		len(i.Values) == 1 && len(i.Values[0]) == len(i.Columns)
}

func (i *InsertStatement) writeSQL(buf *bytes.Buffer) {
	if i == nil {
		return
	}

	if i.With != nil {
		i.With.writeSQL(buf)
		buf.WriteByte(' ')
	}

	if i.extrasRO().MultiTable != nil {
		i.writeMultiTableInsert(buf)
		return
	}
	i.writeInsertHead(buf)

	if i.isSetForm() {
		buf.WriteString(" SET ")
		for idx, col := range i.Columns {
			if idx > 0 {
				buf.WriteString(", ")
			}
			writeColumnRef(buf, col)
			buf.WriteByte(' ')
			buf.WriteString(InsertSetOperator(i.extrasRO().SetColons, idx))
			buf.WriteByte(' ')
			writeExpr(buf, i.Values[0][idx])
		}
	} else {
		if len(i.Columns) > 0 || i.EmptyColumnList {
			buf.WriteString(" (")
			writeColumnRefList(buf, i.Columns)
			buf.WriteByte(')')
		}

		writeDMLOutput(buf, i.Output, i.extrasRO().OutputInto)
		i.writeInsertBeforeSource(buf)

		if exec := i.extrasRO().Exec; exec != nil {
			buf.WriteByte(' ')
			writeStmt(buf, exec)
		} else if i.Query != nil {
			buf.WriteByte(' ')
			writeStmt(buf, i.Query)
		} else if len(i.Values) > 0 {
			buf.WriteByte(' ')
			buf.WriteString(InsertValuesKeyword(i.extrasRO().SingularValue))
			buf.WriteByte(' ')
			if i.extrasRO().ValuesParam && len(i.Values) == 1 {
				writeExprList(buf, i.Values[0])
			} else if i.extrasRO().ValuesRow {
				writeRowConstructorRows(buf, i.Values)
			} else {
				writeValueRows(buf, i.Values)
			}
		} else if i.DefaultValues {
			buf.WriteString(" DEFAULT VALUES")
		}
	}
	i.writeInsertRowAlias(buf)

	if i.OnConflict != nil {
		writeOnConflict(buf, i.OnConflict)
		for _, oc := range i.extrasRO().MoreConflicts {
			writeOnConflict(buf, oc)
		}
	}

	if i.OnDuplicateKey != nil && len(i.OnDuplicateKey.Updates) > 0 {
		buf.WriteString(" ON DUPLICATE KEY UPDATE ")
		writeAssignments(buf, i.OnDuplicateKey.Updates)
	}

	writeReturning(buf, i.Returning, i.extrasRO().ReturningInto, i.extrasRO().ReturningAliases)
	writeLogErrors(buf, i.extrasRO().LogErrors)
	i.writeInsertFormat(buf)
}

// SQL returns the full SQL string for this UPDATE statement, including the
// optional WITH clause, SET assignments, FROM clause, WHERE condition, and
// RETURNING clause.
func (u *UpdateStatement) SQL() string {
	if u == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	u.writeSQL(buf)
	return buf.String()
}

func (u *UpdateStatement) writeSQL(buf *bytes.Buffer) {
	if u == nil {
		return
	}

	if u.With != nil {
		u.With.writeSQL(buf)
		buf.WriteByte(' ')
	}

	x := dmlExtrasRO(u.Extras)
	buf.WriteString("UPDATE ")
	writeDMLModifiers(buf, x.Modifiers)
	writeDMLTop(buf, x.Top)
	x.writeDMLTargets(buf, u.TableName, u.TableNameQuote, u.TableNameDots(), u.Alias, u.AliasQuote)
	if len(u.From) == 0 {
		writeDMLJoins(buf, x.Joins)
	}

	buf.WriteString(" SET ")
	writeAssignments(buf, u.Assignments)
	writeDMLOutput(buf, x.Output, x.OutputInto)

	if len(u.From) > 0 {
		buf.WriteString(" FROM ")
		writeTableRefList(buf, u.From)
		writeDMLJoins(buf, x.Joins)
	}

	if u.Where != nil {
		buf.WriteString(" WHERE ")
		writeExpr(buf, u.Where)
	}
	x.writeDMLOrderLimit(buf)
	writeReturning(buf, u.Returning, x.ReturningInto, x.ReturningAliases)
}

// SQL returns the full SQL string for this DELETE statement, including the
// optional WITH clause, USING clause, WHERE condition, and RETURNING clause.
func (d *DeleteStatement) SQL() string {
	if d == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	d.writeSQL(buf)
	return buf.String()
}

func (d *DeleteStatement) writeSQL(buf *bytes.Buffer) {
	if d == nil {
		return
	}

	if d.With != nil {
		d.With.writeSQL(buf)
		buf.WriteByte(' ')
	}

	x := dmlExtrasRO(d.Extras)
	buf.WriteString("DELETE ")
	writeDMLModifiers(buf, x.Modifiers)
	writeDMLTop(buf, x.Top)
	if !d.NoFrom && (len(d.From) == 0 || x.SQLServerHints != nil || x.OutputInto != nil && x.OutputInto.Following != nil) {
		buf.WriteString("FROM ")
	}
	x.writeDMLTargets(buf, d.TableName, d.TableNameQuote, d.TableNameDots(), d.Alias, d.AliasQuote)
	if opts := x.ClickHouseDelete; opts != nil && opts.OnCluster != nil {
		buf.WriteString(" ON CLUSTER ")
		writeExpr(buf, opts.OnCluster)
	}
	if opts := x.ClickHouseDelete; opts != nil {
		writeClickHousePartitionClause(buf, opts.PartitionExpr, opts.PartitionMode, DDLStyle{})
	}
	if x.IndexedBy != "" {
		buf.WriteString(" INDEXED BY ")
		writeTableAliasQ(buf, x.IndexedBy, x.IndexQuote)
	}
	var history DeleteHistoryOptions
	if x.History != nil {
		history = *x.History
	}
	if len(history.Partitions) > 0 {
		buf.WriteString(" PARTITION (")
		for i, partition := range history.Partitions {
			if i > 0 {
				buf.WriteString(", ")
			}
			partition.writeSQL(buf)
		}
		buf.WriteByte(')')
	}
	if d.BeforeSystemTime != nil {
		buf.WriteString(" BEFORE SYSTEM_TIME ")
		if history.BeforeSystemTimeUnit != "" {
			buf.WriteString(history.BeforeSystemTimeUnit)
			buf.WriteByte(' ')
		}
		writeExpr(buf, d.BeforeSystemTime)
	}
	writeDMLOutput(buf, x.Output, x.OutputInto)

	if len(d.From) > 0 {
		buf.WriteString(" FROM ")
		writeTableRefList(buf, d.From)
	}
	if len(d.Using) > 0 {
		buf.WriteString(" USING ")
		writeTableRefList(buf, d.Using)
	}
	writeDMLJoins(buf, x.Joins)

	if d.Where != nil {
		buf.WriteString(" WHERE ")
		writeExpr(buf, d.Where)
	}
	x.writeDMLOrderLimit(buf)
	writeReturning(buf, d.Returning, x.ReturningInto, x.ReturningAliases)
	if opts := x.ClickHouseDelete; opts != nil {
		writeStatementSettings(buf, opts.Settings, DDLStyle{})
	}
}

// SQL returns the full SQL string for this CREATE TABLE statement including
// column definitions, table constraints, INHERITS, PARTITION BY, and table options.
func (c *CreateTableStatement) SQL() string {
	if c == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	writeCreateTableHead(sb, c, DDLStyle{})
	if c.HasColumnList() {
		sb.WriteString(" (")
		parts := make([]string, 0, len(c.Columns)+len(c.PeriodDefinitions)+len(c.Constraints))
		CreateTableElements(c,
			func(i int) { parts = append(parts, columnDefSQL(&c.Columns[i])) },
			func(i int) { parts = append(parts, c.PeriodDefinitions[i].SQL()) },
			func(i int) { parts = append(parts, tableConstraintSQL(&c.Constraints[i])) })
		sb.WriteString(strings.Join(parts, ", "))
		if c.ClickHouse != nil && c.ClickHouse.TrailingComma {
			sb.WriteByte(',')
		}
		sb.WriteString(")")
	}
	writeCreateTableTail(sb, c, DDLStyle{})
	return sb.String()
}

// SQL returns the full SQL string for this CREATE INDEX statement including
// the UNIQUE modifier, IF NOT EXISTS, USING method, column list, and WHERE predicate.
func (c *CreateIndexStatement) SQL() string {
	if c == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	writeCreateIndex(sb, c, DDLStyle{})
	return sb.String()
}

// SQL returns the SQL representation of this ALTER TABLE statement.
// Note: the parser returns AlterStatement (in alter.go); this method
// is for manually-constructed AlterTableStatement values.
func (a *AlterTableStatement) SQL() string {
	if a == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	sb.WriteString("ALTER TABLE ")
	writeQualifiedName(sb, a.Table)
	for i, action := range a.Actions {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(" ")
		sb.WriteString(alterActionSQL(&action))
	}
	return sb.String()
}

// SQL returns the SQL representation of this DROP statement, including the
// object type, optional IF EXISTS, object names, and CASCADE/RESTRICT behavior.
func (d *DropStatement) SQL() string {
	if d == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	writeDrop(sb, d, DDLStyle{})
	return sb.String()
}

// SQL returns the SQL representation of this TRUNCATE statement, including
// table names, RESTART/CONTINUE IDENTITY options, and CASCADE/RESTRICT behavior.
func (t *TruncateStatement) SQL() string {
	if t == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	writeTruncate(sb, t, DDLStyle{})
	return sb.String()
}

// SQL returns the SQL representation of this WITH clause including any RECURSIVE
// modifier and all CTE definitions.
func (w *WithClause) SQL() string {
	if w == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	w.writeSQL(buf)
	return buf.String()
}

func (w *WithClause) writeSQL(buf *bytes.Buffer) {
	if w == nil {
		return
	}
	buf.WriteString("WITH ")
	if w.Recursive {
		buf.WriteString("RECURSIVE ")
	}
	if w.Prefix != nil {
		buf.WriteString(w.SQLServerPrefix(nil))
	}
	if w.Declarations != "" {
		buf.WriteString(w.Declarations)
		if len(w.CTEs) > 0 {
			buf.WriteByte(' ')
		}
	}
	for i, cte := range w.CTEs {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeCTE(buf, cte)
	}
}

// SQL returns the SQL representation of this set operation as
// "left UNION|EXCEPT|INTERSECT [ALL] right".
func (s *SetOperation) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf)
	return buf.String()
}

func (s *SetOperation) writeSQL(buf *bytes.Buffer) {
	if s == nil {
		return
	}
	if s.Parens > 0 || s.OuterParens > 0 {
		// (A UNION B) ORDER BY x, as written.
		if with, body := HoistParensWith(s); with != nil {
			with.writeSQL(buf)
			buf.WriteByte(' ')
			s = body
		}
		writeRepeated(buf, '(', s.OuterParens+s.Parens)
		s.writeChain(buf)
		writeRepeated(buf, ')', s.Parens)
		writeQueryTail(buf, s.Tail)
		writeRepeated(buf, ')', s.OuterParens)
		return
	}
	s.writeChain(buf)
	writeQueryTail(buf, s.Tail)
}

// writeRepeated writes c n times.
func writeRepeated[N int | int32 | uint8](buf *bytes.Buffer, c byte, n N) {
	for ; n > 0; n-- {
		buf.WriteByte(c)
	}
}

// writeChain writes the operation without its Tail and without the
// parentheses recorded in Parens and OuterParens.
func (s *SetOperation) writeChain(buf *bytes.Buffer) {
	if with, body := HoistLeadingWith(s, ""); with != nil {
		with.writeSQL(buf)
		buf.WriteByte(' ')
		body.writeBody(buf)
		return
	}
	s.writeBody(buf)
}

// writeBody writes the operation without its Tail and without looking for
// a WITH clause to hoist; a left operand that is a set operation is a link
// of the same chain, not a new one, unless it is parenthesized.
func (s *SetOperation) writeBody(buf *bytes.Buffer) {
	if SetOperandNeedsParens(s, false, "") {
		buf.WriteByte('(')
		writeStmt(buf, s.Left)
		buf.WriteByte(')')
	} else if left, ok := s.Left.(*SetOperation); ok && left != nil && left.Parens == 0 && left.OuterParens == 0 {
		left.writeBody(buf)
		writeQueryTail(buf, left.Tail)
	} else {
		writeStmt(buf, s.Left)
	}
	buf.WriteByte(' ')
	op, _ := SetOperationKeyword(s, "")
	buf.WriteString(op)
	writeSetMatchColumns(buf, s.ColumnMatch, DDLStyle{})
	buf.WriteByte(' ')
	if SetOperandNeedsParens(s, true, "") {
		buf.WriteByte('(')
		writeStmt(buf, s.Right)
		buf.WriteByte(')')
	} else {
		writeStmt(buf, s.Right)
	}
}

// SQL returns the SQL representation of this VALUES clause as
// "VALUES (v1, v2), (v3, v4), ...".
func (v *Values) SQL() string {
	if v == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	v.writeSQL(buf)
	return buf.String()
}

func (v *Values) writeSQL(buf *bytes.Buffer) {
	if v == nil {
		return
	}
	if v.With != nil {
		v.With.writeSQL(buf)
		buf.WriteByte(' ')
	}
	buf.WriteString("VALUES ")
	if v.RowConstructor {
		writeRowConstructorRows(buf, v.Rows)
	} else {
		writeValueRows(buf, v.Rows)
	}
	writeQueryTail(buf, v.Tail)
}

// SQL returns the full SQL string for this CREATE VIEW statement including the
// optional OR REPLACE, TEMPORARY, IF NOT EXISTS, column list, SELECT query,
// and WITH CHECK OPTION clause.
func (c *CreateViewStatement) SQL() string {
	if c == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	writeCreateView(sb, c, DDLStyle{})
	return sb.String()
}

// SQL returns the full SQL string for this CREATE MATERIALIZED VIEW statement.
func (c *CreateMaterializedViewStatement) SQL() string {
	if c == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	writeCreateMaterializedView(sb, c, DDLStyle{})
	return sb.String()
}

// SQL returns the SQL string for this REFRESH MATERIALIZED VIEW statement.
func (r *RefreshMaterializedViewStatement) SQL() string {
	if r == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	sb.WriteString("REFRESH MATERIALIZED VIEW ")
	if r.Concurrently {
		sb.WriteString("CONCURRENTLY ")
	}
	writeQualifiedNameDots(sb, r.Name, r.NameQuote, r.nameDots)
	if mode := r.DependencyMode.String(); mode != "" {
		sb.WriteByte(' ')
		sb.WriteString(mode)
	}
	if r.WithData != nil {
		if *r.WithData {
			sb.WriteString(" WITH DATA")
		} else {
			sb.WriteString(" WITH NO DATA")
		}
	}
	return sb.String()
}

// SQL returns the full SQL string for this MERGE statement including the target,
// source, ON condition, and all WHEN MATCHED/NOT MATCHED clauses.
func (m *MergeStatement) SQL() string {
	if m == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	if m.With != nil {
		m.With.writeSQL(sb)
		sb.WriteByte(' ')
	}
	sb.WriteString("MERGE ")
	writeDMLTop(sb, m.Top)
	sb.WriteString("INTO ")
	sb.WriteString(tableRefSQL(&m.TargetTable))
	if m.TargetAlias != "" {
		sb.WriteString(" ")
		if m.TargetAliasAS {
			sb.WriteString("AS ")
		}
		writeTableAliasQ(sb, m.TargetAlias, m.TargetAliasQuote)
	}
	sb.WriteString(" USING ")
	sb.WriteString(tableRefSQL(&m.SourceTable))
	if m.SourceAlias != "" {
		sb.WriteString(" ")
		if m.SourceAliasAS {
			sb.WriteString("AS ")
		}
		writeTableAliasQ(sb, m.SourceAlias, m.SourceAliasQuote)
		// The alias moved off SourceTable, so its column list renders here.
		sb.WriteString(TableColumnAliasesSQL(&m.SourceTable))
	}
	if m.Using != nil {
		writeMergeUsing(sb, m.Using.Columns, identityKeyword)
	} else {
		sb.WriteString(" ON ")
		sb.WriteString(exprSQL(m.OnCondition))
	}

	if m.RemoveDuplicates {
		sb.WriteString(" REMOVE DUPLICATES")
	}
	for _, when := range m.WhenClauses {
		sb.WriteString(" WHEN ")
		switch when.Type {
		case "MATCHED":
			sb.WriteString("MATCHED")
		case "NOT_MATCHED":
			sb.WriteString("NOT MATCHED")
		case "NOT_MATCHED_BY_SOURCE":
			sb.WriteString("NOT MATCHED BY SOURCE")
		case "NOT_MATCHED_BY_TARGET":
			sb.WriteString("NOT MATCHED BY TARGET")
		default:
			// An unknown kind is left out: "WHEN  THEN" does not parse.
			sb.WriteString(MergeWhenText(when.Type))
		}
		if when.Condition != nil {
			sb.WriteString(" AND ")
			sb.WriteString(exprSQL(when.Condition))
		}
		sb.WriteString(" THEN ")
		if when.Action != nil {
			sb.WriteString(mergeActionSQL(when.Action))
			sb.WriteString(mergeActionWhereSQL(when.Action))
		}
	}
	m.writeMergeTail(sb)

	return sb.String()
}

// DML types from dml.go

// SQL returns the SQL representation of this Select node (dml.go type), which
// is a simplified SELECT structure used in compatibility code paths.
// For full-featured SELECT parsing use SelectStatement.SQL() instead.
func (s *Select) SQL() string {
	if s == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	sb.WriteString("SELECT ")
	if s.Distinct {
		sb.WriteString("DISTINCT ")
	}
	sb.WriteString(exprListSQL(s.Columns))
	if len(s.From) > 0 {
		sb.WriteString(" FROM ")
		froms := make([]string, len(s.From))
		for i := range s.From {
			froms[i] = tableRefSQL(&s.From[i])
		}
		sb.WriteString(strings.Join(froms, ", "))
	}
	if s.Where != nil {
		sb.WriteString(" WHERE ")
		sb.WriteString(exprSQL(s.Where))
	}
	if len(s.GroupBy) > 0 {
		sb.WriteString(" GROUP BY ")
		sb.WriteString(exprListSQL(s.GroupBy))
	}
	if s.Having != nil {
		sb.WriteString(" HAVING ")
		sb.WriteString(exprSQL(s.Having))
	}
	if len(s.OrderBy) > 0 {
		sb.WriteString(" ORDER BY ")
		sb.WriteString(orderBySQL(s.OrderBy))
	}
	if s.Limit != nil {
		fmt.Fprintf(sb, " LIMIT %d", *s.Limit)
	}
	if s.Offset != nil {
		fmt.Fprintf(sb, " OFFSET %d", *s.Offset)
	}
	return sb.String()
}

// SQL returns the SQL representation of this Insert node (dml.go type).
// For the full-featured INSERT use InsertStatement.SQL() instead.
func (i *Insert) SQL() string {
	if i == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	sb.WriteString("INSERT INTO ")
	sb.WriteString(tableRefSQL(&i.Table))
	if len(i.Columns) > 0 {
		sb.WriteString(" (")
		sb.WriteString(ColumnRefListSQL(i.Columns))
		sb.WriteString(")")
	}
	if len(i.Values) > 0 {
		sb.WriteString(" VALUES ")
		rows := make([]string, len(i.Values))
		for idx, row := range i.Values {
			vals := make([]string, len(row))
			for j, v := range row {
				vals[j] = exprSQL(v)
			}
			rows[idx] = "(" + strings.Join(vals, ", ") + ")"
		}
		sb.WriteString(strings.Join(rows, ", "))
	}
	if len(i.ReturningClause) > 0 {
		sb.WriteString(" RETURNING ")
		sb.WriteString(exprListSQL(i.ReturningClause))
	}
	return sb.String()
}

// SQL returns the SQL representation of this Update node (dml.go type).
// For the full-featured UPDATE use UpdateStatement.SQL() instead.
func (u *Update) SQL() string {
	if u == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	sb.WriteString("UPDATE ")
	sb.WriteString(tableRefSQL(&u.Table))
	sb.WriteString(" SET ")
	upds := make([]string, len(u.Updates))
	for i, upd := range u.Updates {
		op, value := SplitAssignment(upd.Value)
		upds[i] = ColumnRefSQL(upd.Column) + " " + op + " " + exprSQL(value)
	}
	sb.WriteString(strings.Join(upds, ", "))
	if u.Where != nil {
		sb.WriteString(" WHERE ")
		sb.WriteString(exprSQL(u.Where))
	}
	if len(u.ReturningClause) > 0 {
		sb.WriteString(" RETURNING ")
		sb.WriteString(exprListSQL(u.ReturningClause))
	}
	return sb.String()
}

// SQL returns the SQL representation of this Delete node (dml.go type).
// For the full-featured DELETE use DeleteStatement.SQL() instead.
func (d *Delete) SQL() string {
	if d == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	sb.WriteString("DELETE FROM ")
	sb.WriteString(tableRefSQL(&d.Table))
	if d.Where != nil {
		sb.WriteString(" WHERE ")
		sb.WriteString(exprSQL(d.Where))
	}
	if len(d.ReturningClause) > 0 {
		sb.WriteString(" RETURNING ")
		sb.WriteString(exprListSQL(d.ReturningClause))
	}
	return sb.String()
}

// ============================================================
// Helper functions
// ============================================================

// sqlWriter is implemented by nodes that can render themselves directly into
// a shared buffer, avoiding an intermediate string per node.
type sqlWriter interface {
	writeSQL(buf *bytes.Buffer)
}

// writeExpr renders e into buf, using writeSQL when available and falling
// back to SQL() and then TokenLiteral(), mirroring exprSQL.
func writeExpr(buf *bytes.Buffer, e Expression) {
	if e == nil {
		return
	}
	if w, ok := e.(sqlWriter); ok {
		w.writeSQL(buf)
		return
	}
	if s, ok := e.(interface{ SQL() string }); ok {
		buf.WriteString(s.SQL())
		return
	}
	buf.WriteString(e.TokenLiteral())
}

// writeStmt renders s into buf, using writeSQL when available and falling
// back to SQL() and then TokenLiteral(), mirroring stmtSQL.
func writeStmt(buf *bytes.Buffer, s Statement) {
	if s == nil {
		return
	}
	if w, ok := s.(sqlWriter); ok {
		w.writeSQL(buf)
		return
	}
	if sq, ok := s.(interface{ SQL() string }); ok {
		buf.WriteString(sq.SQL())
		return
	}
	// Statements such as CREATE SEQUENCE render through ToSQL only.
	if tq, ok := s.(interface{ ToSQL() string }); ok {
		buf.WriteString(tq.ToSQL())
		return
	}
	buf.WriteString(s.TokenLiteral())
}

// exprSQL dispatches to the SQL() method of any expression
func exprSQL(e Expression) string {
	if e == nil {
		return ""
	}
	if s, ok := e.(interface{ SQL() string }); ok {
		return s.SQL()
	}
	return e.TokenLiteral()
}

// stmtSQL dispatches to the SQL() method of any statement
func stmtSQL(s Statement) string {
	if s == nil {
		return ""
	}
	if sq, ok := s.(interface{ SQL() string }); ok {
		return sq.SQL()
	}
	if tq, ok := s.(interface{ ToSQL() string }); ok {
		return tq.ToSQL()
	}
	return s.TokenLiteral()
}

func exprListSQL(exprs []Expression) string {
	buf := getBuf()
	defer putBuf(buf)
	writeExprList(buf, exprs)
	return buf.String()
}

// writeExprList writes exprs separated by ", " (strings.Join semantics: a
// separator is written between every pair, even around empty renderings).
func writeExprList(buf *bytes.Buffer, exprs []Expression) {
	for i, e := range exprs {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeExpr(buf, e)
	}
}

// writeValueRows writes "(v1, v2), (v3, v4)" for VALUES rows.
func writeValueRows(buf *bytes.Buffer, rows [][]Expression) {
	for i, row := range rows {
		if i > 0 {
			buf.WriteString(", ")
		}
		buf.WriteByte('(')
		writeExprList(buf, row)
		buf.WriteByte(')')
	}
}

// writeAssignments writes "col = value, ..." for SET clauses.
func writeAssignments(buf *bytes.Buffer, upds []UpdateExpression) {
	for i := range upds {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeColumnRef(buf, upds[i].Column)
		if w, ok := upds[i].Value.(*WriteExpression); ok {
			w.writeSQL(buf)
			continue
		}
		buf.WriteByte(' ')
		op, value := SplitAssignment(upds[i].Value)
		buf.WriteString(op)
		buf.WriteByte(' ')
		writeExpr(buf, value)
	}
}

func orderBySQL(orders []OrderByExpression) string {
	buf := getBuf()
	defer putBuf(buf)
	writeOrderBy(buf, orders)
	return buf.String()
}

func writeOrderBy(buf *bytes.Buffer, orders []OrderByExpression) {
	for i := range orders {
		o := &orders[i]
		if i > 0 {
			buf.WriteString(", ")
		}
		writeExpr(buf, o.Expression)
		if op := OrderUsingOperatorText(o.UsingOperator); op != "" {
			buf.WriteString(" USING ")
			buf.WriteString(op)
		} else if !o.Ascending {
			buf.WriteString(" DESC")
		} else if o.ExplicitAsc {
			buf.WriteString(" ASC")
		}
		if o.NullsFirst != nil {
			if *o.NullsFirst {
				buf.WriteString(" NULLS FIRST")
			} else {
				buf.WriteString(" NULLS LAST")
			}
		}
		if o.Collate != nil {
			buf.WriteString(" COLLATE ")
			writeExpr(buf, o.Collate)
		}
		if o.WithFill != nil {
			writeWithFill(buf, o.WithFill)
		}
	}
}

// writeWithFill renders a ClickHouse "WITH FILL [FROM x] [TO y] [STEP z]" modifier.
func writeWithFill(buf *bytes.Buffer, w *WithFillClause) {
	if w == nil {
		return
	}
	buf.WriteString(" WITH FILL")
	if w.From != nil {
		buf.WriteString(" FROM ")
		writeExpr(buf, w.From)
	}
	if w.To != nil {
		buf.WriteString(" TO ")
		writeExpr(buf, w.To)
	}
	if w.Step != nil {
		buf.WriteString(" STEP ")
		writeExpr(buf, w.Step)
	}
	if w.Staleness != nil {
		buf.WriteString(" STALENESS ")
		writeExpr(buf, w.Staleness)
	}
}

func tableRefSQL(t *TableReference) string {
	buf := getBuf()
	defer putBuf(buf)
	writeTableRef(buf, t)
	return buf.String()
}

func writeTableRef(buf *bytes.Buffer, t *TableReference) {
	if t.Lateral {
		buf.WriteString("LATERAL ")
	}
	if g := t.joinGroup(); g != nil {
		writeJoinGroup(buf, g)
	} else {
		if t.Subquery != nil {
			buf.WriteByte('(')
			t.Subquery.writeSQL(buf)
			buf.WriteByte(')')
		} else if rows := RowsFromSQL(t, nil); rows != "" {
			buf.WriteString(rows)
		} else if t.TableFunc != nil {
			t.TableFunc.writeSQLWithLink(buf, t)
			if t.WithOrdinality {
				buf.WriteString(" WITH ORDINALITY")
			}
		} else if t.SetSubquery != nil {
			buf.WriteByte('(')
			t.SetSubquery.writeSQL(buf)
			buf.WriteByte(')')
		} else if m := t.modifiersRO(); m.Values != nil {
			if m.ValuesBare {
				m.Values.writeSQL(buf)
			} else {
				buf.WriteByte('(')
				m.Values.writeSQL(buf)
				buf.WriteByte(')')
			}
		} else if d := m.dialectTable(); d.Pipe != nil {
			buf.WriteByte('(')
			d.Pipe.writeSQL(buf)
			buf.WriteByte(')')
		} else if d.Query != nil {
			if source, ok := d.Query.(*RedshiftUnpivotSource); ok {
				source.writeSQL(buf)
			} else {
				buf.WriteByte('(')
				writeStmt(buf, d.Query)
				buf.WriteByte(')')
			}
		} else if d.File {
			buf.WriteString(DuckDBFileSQL(t.Name))
		} else if d.StageLocation != nil {
			d.StageLocation.writeSQL(buf, DDLStyle{})
		} else if x := d.SQLServer; x != nil && x.Method != nil {
			writeExpr(buf, x.Method)
		} else if x != nil && x.Predict != nil {
			x.Predict.writeSQL(buf, DDLStyle{}, nil)
		} else {
			if t.Only {
				buf.WriteString("ONLY ")
				if d.OnlyParenthesized {
					buf.WriteByte('(')
				}
			}
			if m.UnpivotObject {
				buf.WriteString("UNPIVOT ")
			}
			if m.FlowResult && ValidFlowResult(t.Name) {
				buf.WriteString(t.Name)
			} else {
				writeQualifiedNameDots(buf, t.Name, t.NameQuote, t.NameDots())
			}
			if t.Only && d.OnlyParenthesized {
				buf.WriteByte(')')
			}
			writeTableRefNameSuffix(buf, t)
		}
	}
	if x := t.SQLServerSource(); x != nil && len(x.Schema) > 0 {
		x.writeRowsetSchema(buf, DDLStyle{})
	}
	writeTableRefPreAlias(buf, t, identityKeyword)
	if t.Alias != "" && !tableAliasFollowsClause(t) {
		buf.WriteByte(' ')
		if t.AliasAS || TableAliasNeedsAS(t.Alias, t.AliasQuote) {
			buf.WriteString("AS ")
		}
		writeTableAliasQ(buf, t.Alias, t.AliasQuote)
		writeTableColumnAliases(buf, t)
	} else if t.ColumnAliases != nil && t.ColumnAliases.AnonymousRecord {
		buf.WriteString(" AS ")
		writeTableColumnAliases(buf, t)
	} else {
		buf.WriteString(TableRefSourceAliasSQL(t))
	}
	writeTableRefPostAlias(buf, t, identityKeyword)
	// Parser order: table hints, then PIVOT/UNPIVOT, then its AS alias (#604).
	if len(t.TableHints) > 0 && !t.SQLServerHintsBeforeAlias() {
		writeTableHints(buf, t.TableHints, t.modifiersRO().HintsNoWith)
	}
	writePivotClause(buf, t.Pivot)
	writeUnpivotClause(buf, t.Unpivot)
	if t.MatchRecognize != nil {
		writeMatchRecognize(buf, t.MatchRecognize, identityKeyword)
	}
	if t.Alias != "" && tableAliasFollowsClause(t) {
		buf.WriteString(" AS ")
		writeTableAliasQ(buf, t.Alias, t.AliasQuote)
		writeTableColumnAliases(buf, t)
	}
}

// writeTableColumnAliases writes the column alias list of a table function
// alias, as in unnest(arr) AS g(a, b). The list is written only for a table
// function, the one table reference the parser reads it for.
func writeTableColumnAliases(buf *bytes.Buffer, t *TableReference) {
	if t.ColumnAliases == nil || len(t.ColumnAliases.Names) == 0 {
		return
	}
	buf.WriteByte('(')
	writeColumnAliasEntries(buf, t.ColumnAliases, nil)
	buf.WriteByte(')')
}

// writeTableRefList writes refs separated by ", ".
func writeTableRefList(buf *bytes.Buffer, refs []TableReference) {
	for i := range refs {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeTableRef(buf, &refs[i])
	}
}

func writeJoin(buf *bytes.Buffer, j *JoinClause) {
	defer writeCloseParens(buf, j)
	if j.Comma {
		buf.WriteString(", ")
		writeTableRef(buf, &j.Right)
		return
	}
	writeJoinKeywords(buf, j)
	buf.WriteByte(' ')
	writeTableRef(buf, &j.Right)
	if j.MatchCondition != nil {
		buf.WriteString(" MATCH_CONDITION (")
		writeExpr(buf, j.MatchCondition)
		buf.WriteByte(')')
	}
	if len(j.Using) > 0 {
		buf.WriteString(" USING (")
		for i, u := range j.Using {
			if i > 0 {
				buf.WriteString(", ")
			}
			writeExpr(buf, u)
		}
		buf.WriteByte(')')
		if m := j.Right.ColumnAliases; m != nil && m.UsingAlias != "" {
			buf.WriteString(" AS ")
			writeTableAliasQ(buf, m.UsingAlias, m.UsingAliasQuote)
		}
	} else if j.Condition != nil {
		buf.WriteString(" ON ")
		writeExpr(buf, j.Condition)
	}
}

// writeWindowSpec writes the inside of a window spec's parentheses: the
// space-separated base (existing) window name, PARTITION BY, ORDER BY and
// frame parts that are present. w.Name is never written here; callers write
// it outside the parentheses (OVER w, WINDOW w AS (...)).
func writeWindowSpec(buf *bytes.Buffer, base string, baseQuote NameQuote, w *WindowSpec) {
	first := true
	sep := func() {
		if !first {
			buf.WriteByte(' ')
		}
		first = false
	}
	if base != "" {
		sep()
		writeNameQ(buf, base, baseQuote)
	}
	if len(w.PartitionBy) > 0 {
		sep()
		buf.WriteString("PARTITION BY ")
		writeExprList(buf, w.PartitionBy)
	}
	if len(w.OrderBy) > 0 {
		sep()
		buf.WriteString("ORDER BY ")
		writeOrderBy(buf, w.OrderBy)
	}
	if w.FrameClause != nil {
		sep()
		writeWindowFrame(buf, w.FrameClause)
	}
}

func writeWindowFrame(buf *bytes.Buffer, f *WindowFrame) {
	buf.WriteString(FrameUnitText(f.Type))
	if f.End != nil {
		buf.WriteString(" BETWEEN ")
		writeFrameBound(buf, &f.Start)
		buf.WriteString(" AND ")
		writeFrameBound(buf, f.End)
	} else {
		buf.WriteByte(' ')
		writeFrameBound(buf, &f.Start)
	}
	if ex := FrameExcludeText(f.Exclude); ex != "" {
		buf.WriteString(" EXCLUDE ")
		buf.WriteString(ex)
	}
}

// writeFrameBound renders a single window frame bound. A numeric bound keeps
// its offset in Value (e.g. Value=2, Type="PRECEDING"); CURRENT ROW and the
// UNBOUNDED forms carry no Value.
func writeFrameBound(buf *bytes.Buffer, b *WindowFrameBound) {
	if b.Value != nil {
		writeExpr(buf, b.Value)
		buf.WriteByte(' ')
	}
	buf.WriteString(FrameBoundText(b.Type))
}

func writeFetch(buf *bytes.Buffer, f *FetchClause) {
	if f.OffsetValue != nil {
		buf.WriteString(" OFFSET ")
		writeInt(buf, *f.OffsetValue)
		buf.WriteString(" ROWS")
	}
	buf.WriteString(" FETCH ")
	if f.Approx {
		buf.WriteString("APPROX ")
	}
	buf.WriteString(FetchTypeText(f.FetchType))
	if f.FetchValue != nil {
		buf.WriteByte(' ')
		writeInt(buf, *f.FetchValue)
	} else if f.FetchExpr != nil {
		buf.WriteByte(' ')
		writeExpr(buf, f.FetchExpr)
	}
	if f.IsPercent {
		buf.WriteString(" PERCENT")
	}
	buf.WriteByte(' ')
	buf.WriteString(FetchRowsKeyword(f))
	if f.WithTies {
		buf.WriteString(" WITH TIES")
	} else {
		buf.WriteString(" ONLY")
	}
}

func writeFor(buf *bytes.Buffer, f *ForClause) {
	for ; f != nil; f = f.Next {
		writeForOne(buf, f)
	}
}

func writeForOne(buf *bytes.Buffer, f *ForClause) {
	if f.LockInShareMode {
		buf.WriteString(" LOCK IN SHARE MODE")
		if f.NoWait {
			buf.WriteString(" NOWAIT")
		}
		writeLockWait(buf, f)
		return
	}
	buf.WriteString(" FOR ")
	buf.WriteString(LockTypeText(f.LockType))
	if len(f.Tables) > 0 {
		buf.WriteString(" OF ")
		for i, name := range f.Tables {
			if i > 0 {
				buf.WriteString(", ")
			}
			writeQualifiedNameDots(buf, name, nameQuoteAt(f.TableQuotes, i), f.TableDots(i))
		}
	}
	if f.NoWait {
		buf.WriteString(" NOWAIT")
	}
	if f.SkipLocked {
		buf.WriteString(" SKIP LOCKED")
	}
	writeLockWait(buf, f)
}

func writeCTE(buf *bytes.Buffer, cte *CommonTableExpr) {
	// ClickHouse scalar CTE: WITH <expr> AS <name>
	if cte.ScalarExpr != nil {
		writeExpr(buf, cte.ScalarExpr)
		buf.WriteString(" AS ")
		writeTableAliasQ(buf, cte.Name, cte.NameQuote)
		return
	}
	// A CTE name is quoted like a table alias, so position-only words
	// (WITH source AS ...) stay bare and keep their case semantics.
	writeTableAliasQ(buf, cte.Name, cte.NameQuote)
	if len(cte.Columns) > 0 {
		buf.WriteString(" (")
		writeNameListQ(buf, cte.Columns, cte.ColumnQuotes)
		buf.WriteByte(')')
	}
	if cte.UsingKey != nil {
		buf.WriteString(CTEUsingKeySQL(cte.UsingKey, identityKeyword))
	}
	buf.WriteString(" AS ")
	if cte.Materialized != nil {
		if *cte.Materialized {
			buf.WriteString("MATERIALIZED ")
		} else {
			buf.WriteString("NOT MATERIALIZED ")
		}
	}
	buf.WriteByte('(')
	writeStmt(buf, cte.Statement)
	buf.WriteByte(')')
	writeCTESearchCycle(buf, cte, identityKeyword)
}

func writeOnConflict(buf *bytes.Buffer, oc *OnConflict) {
	buf.WriteString(" ON CONFLICT")
	if len(oc.Target) > 0 {
		buf.WriteString(" (")
		writeColumnRefList(buf, oc.Target)
		buf.WriteByte(')')
	}
	if oc.TargetWhere != nil {
		buf.WriteString(" WHERE ")
		writeExpr(buf, oc.TargetWhere)
	}
	if oc.Constraint != "" {
		buf.WriteString(" ON CONSTRAINT ")
		writeColumnName(buf, oc.Constraint)
	}
	if oc.Action.DoNothing {
		buf.WriteString(" DO NOTHING")
	} else if len(oc.Action.DoUpdate) > 0 {
		buf.WriteString(" DO UPDATE SET ")
		writeAssignments(buf, oc.Action.DoUpdate)
		if oc.Action.Where != nil {
			buf.WriteString(" WHERE ")
			writeExpr(buf, oc.Action.Where)
		}
	}
}

// SQL returns "name = value" for one ClickHouse query-level setting.
func (q *QuerySetting) SQL() string {
	if q == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	q.writeSQL(buf)
	return buf.String()
}

func (q *QuerySetting) writeSQL(buf *bytes.Buffer) {
	writeOneName(buf, q.Name)
	buf.WriteString(" = ")
	writeExpr(buf, q.Value)
}

// writeQuerySettings writes a comma-separated ClickHouse SETTINGS list
// (without the SETTINGS keyword).
func writeQuerySettings(buf *bytes.Buffer, settings []QuerySetting) {
	for i := range settings {
		if i > 0 {
			buf.WriteString(", ")
		}
		(&settings[i]).writeSQL(buf)
	}
}

func referenceSQL(r *ReferenceDefinition) string {
	sb := getBuf()
	defer putBuf(sb)
	sb.WriteString("REFERENCES ")
	writeQualifiedNameDots(sb, r.Table, r.TableQuote, r.TableDots())
	if len(r.Columns) > 0 {
		sb.WriteString(" (")
		writeColumnNameListQ(sb, r.Columns, r.ColumnQuotes)
		sb.WriteString(")")
	}
	if m := MatchText(r.Match); m != "" {
		sb.WriteString(" MATCH ")
		sb.WriteString(m)
	}
	update := func() {
		if a := ReferentialActionText(r.OnUpdate); a != "" {
			sb.WriteString(" ON UPDATE ")
			sb.WriteString(a)
		}
	}
	if r.UpdateFirst {
		update()
	}
	if a := ReferentialActionText(r.OnDelete); a != "" {
		sb.WriteString(" ON DELETE ")
		sb.WriteString(a)
		if len(r.DeleteColumns) > 0 {
			sb.WriteString(" (")
			writeColumnNameListQ(sb, r.DeleteColumns, r.DeleteColumnQuotes)
			sb.WriteByte(')')
		}
	}
	if !r.UpdateFirst {
		update()
	}
	return sb.String()
}

func alterActionSQL(a *AlterTableAction) string {
	switch a.Type {
	case "ADD COLUMN":
		s := "ADD COLUMN "
		if a.ColumnDef != nil {
			s += columnDefSQL(a.ColumnDef)
		}
		return s
	case "DROP COLUMN":
		return "DROP COLUMN " + QuoteColumnName(a.ColumnName)
	case "ADD CONSTRAINT":
		if a.Constraint != nil {
			return "ADD " + tableConstraintSQL(a.Constraint)
		}
		return "ADD CONSTRAINT"
	default:
		// An unknown action is dropped (see AlterTableActionText).
		return AlterTableActionText(a.Type)
	}
}

func mergeActionSQL(a *MergeAction) string {
	if s := DuckDBMergeActionSQL(a, identityKeyword); s != "" {
		return s
	}
	if a.AllColumns && a.By == "NAME" && (a.ActionType == "UPDATE" || a.ActionType == "INSERT") {
		return a.ActionType + " ALL BY NAME"
	}
	switch a.ActionType {
	case "UPDATE":
		sets := make([]string, len(a.SetClauses))
		for i, s := range a.SetClauses {
			op, value := SplitAssignment(s.Value)
			sets[i] = s.TargetSQL(nil) + " " + op + " " + exprSQL(value)
		}
		return "UPDATE SET " + strings.Join(sets, ", ")
	case "INSERT":
		var sb strings.Builder
		sb.WriteString("INSERT")
		if a.InsertRow {
			sb.WriteString(" ROW")
		} else if a.DefaultValues {
			sb.WriteString(" DEFAULT VALUES")
		} else {
			if len(a.Columns) > 0 {
				sb.WriteString(" (")
				if len(a.InsertColumnRefs) != 0 {
					sb.WriteString(a.QualifiedInsertColumnsSQL(nil))
				} else {
					for i, c := range a.Columns {
						if i > 0 {
							sb.WriteString(", ")
						}
						sb.WriteString(QuoteColumnNameWith(c, nameQuoteAt(a.ColumnQuotes, i)))
					}
				}
				sb.WriteString(")")
			}
			if mode := a.Overriding.String(); mode != "" {
				sb.WriteString(" OVERRIDING " + mode + " VALUE")
			}
			if len(a.Values) > 0 {
				sb.WriteString(" VALUES (")
				vals := make([]string, len(a.Values))
				for i, v := range a.Values {
					vals[i] = exprSQL(v)
				}
				sb.WriteString(strings.Join(vals, ", "))
				sb.WriteString(")")
			}
		}
		return sb.String()
	case "DELETE":
		return "DELETE"
	default:
		// An unknown action is dropped: "THEN" without one does not parse.
		return MergeActionText(a.ActionType)
	}
}

// ToSQL returns the SQL string for CREATE SEQUENCE.
func (s *CreateSequenceStatement) ToSQL() string { return CreateSequenceSQL(s, DDLStyle{}) }

// ToSQL returns the SQL string for DROP SEQUENCE.
func (s *DropSequenceStatement) ToSQL() string { return DropSequenceSQL(s, DDLStyle{}) }

// ToSQL returns the SQL string for ALTER SEQUENCE.
func (s *AlterSequenceStatement) ToSQL() string { return AlterSequenceSQL(s, DDLStyle{}) }

// SQL implements the Expression interface for ForSystemTimeClause.
func (c *ForSystemTimeClause) SQL() string { return c.ToSQL() }

// ToSQL returns the SQL string for a FOR SYSTEM_TIME clause (MariaDB 10.3.4+).
func (c *ForSystemTimeClause) ToSQL() string {
	var b strings.Builder
	b.WriteString("FOR SYSTEM_TIME ")
	switch c.Type {
	case SystemTimeAsOf:
		b.WriteString("AS OF ")
		b.WriteString(temporalPointSQL(c.PointTransaction, c.Point, identityKeyword))
	case SystemTimeBetween:
		b.WriteString("BETWEEN ")
		b.WriteString(temporalPointSQL(c.StartTransaction, c.Start, identityKeyword))
		b.WriteString(" AND ")
		b.WriteString(temporalPointSQL(c.EndTransaction, c.End, identityKeyword))
	case SystemTimeFromTo:
		b.WriteString("FROM ")
		b.WriteString(temporalPointSQL(c.StartTransaction, c.Start, identityKeyword))
		b.WriteString(" TO ")
		b.WriteString(temporalPointSQL(c.EndTransaction, c.End, identityKeyword))
	case SystemTimeContainedIn:
		b.WriteString("CONTAINED IN (")
		b.WriteString(temporalPointSQL(c.StartTransaction, c.Start, identityKeyword))
		b.WriteString(", ")
		b.WriteString(temporalPointSQL(c.EndTransaction, c.End, identityKeyword))
		b.WriteString(")")
	case SystemTimeAll:
		b.WriteString("ALL")
	}
	return b.String()
}

// SQL implements the Expression interface for ConnectByClause.
func (c *ConnectByClause) SQL() string { return c.ToSQL() }

// SQL implements the Expression interface for PeriodDefinition (stub; not used as a standalone expression).
// SQL returns the SQL string for a PERIOD FOR clause in CREATE TABLE.
// Example: PERIOD FOR app_time (valid_from, valid_to)
func (p *PeriodDefinition) SQL() string {
	if p == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("PERIOD FOR ")
	if p.Name != nil {
		b.WriteString(QuoteColumnName(p.Name.Name))
	}
	b.WriteString(" (")
	if p.StartCol != nil {
		b.WriteString(QuoteColumnName(p.StartCol.Name))
	}
	b.WriteString(", ")
	if p.EndCol != nil {
		b.WriteString(QuoteColumnName(p.EndCol.Name))
	}
	b.WriteString(")")
	return b.String()
}

// SQL returns the SQL string for a PRAGMA statement (SQLite).
func (p *PragmaStatement) SQL() string {
	if p == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	sb.WriteString("PRAGMA ")
	if p.Schema != "" {
		if !isBareNameChars(p.Schema, false) {
			writeQuotedIdentifier(sb, p.Schema)
		} else {
			sb.WriteString(p.Schema)
		}
		sb.WriteByte('.')
	}
	if p.Name != "" && !isBareNameChars(p.Name, false) {
		writeQuotedIdentifier(sb, p.Name)
	} else {
		sb.WriteString(p.Name)
	}
	if p.Arg != "" || p.ArgQuoted {
		sb.WriteString("(")
		writePragmaValue(sb, p.Arg, p.ArgQuoted)
		sb.WriteString(")")
	} else if p.Value != "" || p.ValueQuoted {
		sb.WriteString(" = ")
		writePragmaValue(sb, p.Value, p.ValueQuoted)
	}
	return sb.String()
}

// SQL returns the SQL string for a SHOW statement (MySQL).
func (s *ShowStatement) SQL() string {
	if s == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	sb.WriteString("SHOW ")
	writeShowType(sb, s.ShowType)
	if s.ObjectName != "" {
		sb.WriteString(" ")
		if ShowTakesFrom(s.ShowType) {
			sb.WriteString("FROM ")
		}
		writeQualifiedNameDots(sb, s.ObjectName, s.ObjectQuote, s.ObjectDots)
	}
	if s.From != "" {
		sb.WriteString(" FROM ")
		writeNameQ(sb, s.From, s.FromQuote)
	}
	return sb.String()
}

// SQL returns the SQL string for a DESCRIBE statement (MySQL).
func (d *DescribeStatement) SQL() string {
	if d == nil {
		return ""
	}
	var out string
	if d.Source != nil {
		out = d.Prefix() + " " + exprSQL(d.Source)
	} else if d.Details != nil {
		return d.Prefix() + " " + d.Details.RenderSQL(DDLStyle{})
	} else {
		out = d.Prefix() + " " + QuoteQualifiedNameDots(d.TableName, d.TableQuote, d.TableDots)
		if d.Filter != "" {
			out += " " + d.Filter
		}
	}
	if len(d.Settings) > 0 || d.OutputFormat != nil {
		out += statementSettingsSQL(d.Settings, d.OutputFormat, DDLStyle{})
	}
	return out
}

// SQL returns the SQL string for an EXPLAIN / DESCRIBE <statement>.
func (e *ExplainStatement) SQL() string {
	if e == nil {
		return ""
	}
	if e.ConnectionID != nil {
		return e.Keyword + " " + e.ConnectionSQL(DDLStyle{})
	}
	out := strings.Repeat("(", int(e.Parens)) + e.Keyword
	if mode := e.Mode.String(); mode != "" {
		out += " " + mode
	}
	if len(e.Settings) != 0 {
		out += " " + explainSettingsSQL(e.Settings)
	}
	if e.StructuredOptions != nil {
		if opts := e.StructuredOptions.SQL(nil); opts != "" {
			out += " " + opts
		}
	} else if e.Options != "" {
		out += " " + e.Options
	}
	if e.Statement != nil {
		out += " " + stmtSQL(e.Statement)
	}
	return out + strings.Repeat(")", int(e.Parens))
}

// SQL returns the SQL string for a REPLACE statement (MySQL).
func (r *ReplaceStatement) SQL() string {
	if r == nil {
		return ""
	}
	sb := getBuf()
	defer putBuf(sb)
	r.writeReplaceSQL(sb, nil)
	return sb.String()
}

// ToSQL returns the SQL string for a CONNECT BY clause (MariaDB 10.2+).
func (c *ConnectByClause) ToSQL() string {
	var b strings.Builder
	b.WriteString("CONNECT BY ")
	if c.NoCycle {
		b.WriteString("NOCYCLE ")
	}
	b.WriteString(exprSQL(c.Condition))
	return b.String()
}

// SQL renders a ClickHouse SAMPLE clause, e.g. "SAMPLE 0.1" or
// "SAMPLE 1/10 OFFSET 2/10".
func (s *SampleClause) SQL() string {
	return SampleExpressionSQL(s, nil)
}
