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

package parser

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// This file records how names were delimited in the source (ast.NameQuote),
// so renderers can keep the quotes a name needs: "CreatedAt" quoted for its
// case, "table" quoted because it is a keyword, a MySQL `exists` alias with
// its backticks, and an Oracle bare emp# without any.

// nameRules selects how the parser marks delimited names.
type nameRules uint8

const (
	// namesEngine marks what the dialect's engine needs to read the same
	// name, keeping the source's quotes where a bare name could read
	// differently.
	namesEngine nameRules = iota
	// namesStable is the rule set fingerprints were stored with (see
	// WithStableNameMarks).
	namesStable
	// namesRetarget is namesEngine for a tree rendered for another dialect
	// (see internal/parsehook.ParseForRetarget): the target decides the
	// delimiters of a double-quoted name, and a delimited name that the
	// target's engine reserves stays delimited.
	namesRetarget
	// namesKeepAll retains optional delimiters when replacing previously
	// verbatim SQL Server statements or engine arguments with typed nodes.
	namesKeepAll
)

// delimitedNameMustStayQuoted reports whether name, written delimited with
// quote in the source, must keep delimiters to mean the same name: see
// ast.DelimitedNameMustStayQuoted, plus any word the tokenizer reads as a
// keyword when bare.
func (p *Parser) delimitedNameMustStayQuoted(name string, quote rune) bool {
	if quote == 0 {
		return false
	}
	if p.names == namesKeepAll {
		return true
	}
	if p.names == namesStable {
		return namequote.MustStayQuoted(name, keywords.SQLDialect(p.dialect))
	}
	if quote == '"' && p.names != namesRetarget && p.doubleQuoteMayBeString() {
		// Bare, the name would be read differently where a double-quoted
		// token may be a string (MySQL without ANSI_QUOTES): keep the
		// quotes the source wrote. A tree rendered for another dialect
		// takes the target's delimiters instead.
		return true
	}
	return p.target.NeedsDelimiters(name) || namequote.MustStayQuotedForEngine(name, keywords.SQLDialect(p.dialect))
}

// isOracleBareHashName reports whether the current token is a bare Oracle
// identifier containing '#' after its first character (emp#, s.serial#).
func (p *Parser) isOracleBareHashName() bool {
	return p.oracleNames && strings.IndexByte(p.currentToken.Token.Value, '#') > 0
}

// currentNameQuote returns the NameQuote of the current token read as a
// single-part name: the part is marked when the token is a delimited
// identifier that must stay delimited (see delimitedNameMustStayQuoted).
func (p *Parser) currentNameQuote() ast.NameQuote {
	return p.appendNamePart(0)
}

// aliasNameQuote is currentNameQuote for a select-item alias. An alias that
// is a reserved word and was written bare (AS share) is marked as written
// bare, so the formatter writes it bare again instead of quoting it with
// delimiters the dialect reads differently (ANSI quotes are a string in MySQL
// and a different, lower-case name in Snowflake).
func (p *Parser) aliasNameQuote() ast.NameQuote {
	return p.aliasNameQuoteOf(p.currentIdentQuote())
}

// aliasNameQuoteOf is aliasNameQuote for the known delimiter of the current
// token.
func (p *Parser) aliasNameQuoteOf(quote rune) ast.NameQuote {
	var q ast.NameQuote
	if p.nameQuoteRelevant(quote) {
		q = p.appendNamePartQuoted(0, quote)
	}
	if q == 0 && quote == 0 && p.isBareReservedWord() {
		q = q.WithBareHash(true)
	}
	return q
}

// isBareReservedWord reports whether the current token, a name without
// delimiters, is a reserved word, which is then written bare again.
// Fingerprints were stored without the mark.
func (p *Parser) isBareReservedWord() bool {
	return p.names != namesStable && ast.IsReservedNameWord(p.currentToken.Token.Value)
}

// isUnquotedReservedWord is isBareReservedWord for a token without quotes.
//
//go:noinline
func (p *Parser) isUnquotedReservedWord() bool {
	return p.currentToken.Token.Quote == 0 && p.isBareReservedWord()
}

// isBareKeywordName is isBareReservedWord for a token of a keyword type; a
// plain identifier costs one comparison.
func (p *Parser) isBareKeywordName() bool {
	return p.currentToken.Token.Type >= models.TokenRangeKeywordStart && p.isUnquotedReservedWord()
}

// appendNamePart returns q extended by the current token as the next part of
// a dotted name (see ast.NameQuote.AppendPart).
func (p *Parser) appendNamePart(q ast.NameQuote) ast.NameQuote {
	return p.appendNamePartQuoted(q, p.currentIdentQuote())
}

// nameQuoteRelevant reports whether a name part with delimiter quote (0 for
// a bare part) can record anything in a NameQuote: it is delimited, it is
// an Oracle name that may carry a bare '#', or it is a bare T-SQL variable
// name such as @@global (see isBareVariableName). Hot paths check it before
// calling appendNamePartQuoted, since appending an unmarked part to a zero
// NameQuote leaves it zero. It runs for every name part, so it stays small
// enough to inline: the delimiter, then the precomputed Oracle flag, then
// the first byte of the name before the rest of isBareVariableName.
func (p *Parser) nameQuoteRelevant(quote rune) bool {
	if quote != 0 || p.oracleNames {
		return true
	}
	v := p.currentToken.Token.Value
	return len(v) > 1 && v[0] == '@' && p.currentToken.Token.Quote == 0 && p.names != namesStable
}

// isBareVariableName reports whether the current token is a bare name part
// starting with '@' (SQL Server @@global in @@global.x), which is written
// bare again rather than delimited.
func (p *Parser) isBareVariableName() bool {
	v := p.currentToken.Token.Value
	return len(v) > 1 && v[0] == '@' && p.currentToken.Token.Quote == 0 && p.names != namesStable
}

// appendNamePartQuoted is appendNamePart for a caller that already has the
// current token's delimiter (p.currentIdentQuote()).
func (p *Parser) appendNamePartQuoted(q ast.NameQuote, quote rune) ast.NameQuote {
	if q.DropsOnAppend() {
		p.noteLostDelimiter()
	}
	if quote == 0 {
		q = q.AppendPart(false)
		if p.isOracleBareHashName() || p.isBareVariableName() {
			q = q.WithBareHash(true)
		}
		return q
	}
	keep := quote == models.QuoteBigQueryBacktick || p.delimitedNameMustStayQuoted(p.currentToken.Token.Value, quote)
	q = q.AppendPart(keep)
	if keep && (!q.HasStyle() || quote == models.QuoteBigQueryBacktick) { // one escaped part escapes them all
		q = q.WithStyle(quote)
	}
	return q
}

// calledNameQuote returns q, the NameQuote of the delimited name of a one-part
// call, for a tree rendered for another dialect. Only MySQL and MariaDB never
// read a delimited name as a built-in function; "replace"(a, b, c) is the
// built-in one in PostgreSQL, and delimiting it for MySQL, which reserves
// REPLACE, would call a stored function.
func (p *Parser) calledNameQuote(q ast.NameQuote, name string) ast.NameQuote {
	if p.target == 0 || !q.Part(0) || p.isMySQLFamily() || namequote.MustStayQuotedForEngine(name, keywords.SQLDialect(p.dialect)) {
		return q
	}
	return 0
}

// wholeFunctionNameQuote returns q, the NameQuote of a single-part function
// name, marked as one delimited token when the name is delimited and its text
// has dots ("a.b"(1)), so it is written back as that token and not as the
// function b of schema a. The dots of a token with too many of them for that
// mark are returned instead, or noted as a lost delimiter.
func (p *Parser) wholeFunctionNameQuote(q ast.NameQuote, name string, pos models.Location) (ast.NameQuote, ast.NameDots) {
	if !q.Part(0) || p.names == namesStable || strings.IndexByte(name, '.') < 0 {
		return q, 0
	}
	n := strings.Count(name, ".")
	if n <= ast.MaxWholeDots {
		return q.WithWhole(), 0
	}
	d, ok := ast.NameDots(0).AppendPart(n, true)
	if !ok {
		p.noteLostDelimiterAt(pos)
	}
	return q, d
}

// nameDotsBetween returns the NameDots of the dotted name made of the tokens
// [from, to). ok is false when a dot inside a part cannot be recorded. The
// range must start at the first part of the name: an empty part is recognised
// by the period before it, which is read from the token at i-1.
func (p *Parser) nameDotsBetween(from, to int) (d ast.NameDots, ok bool) {
	for i := from; i < to; i++ {
		t := p.tokens[i].Token
		if t.Type == models.TokenTypePeriod {
			if p.tokens[i-1].Token.Type != models.TokenTypePeriod {
				continue
			}
			t.Value, t.Quote = "", 0 // db..t: an empty part
		}
		delimited := t.Quote != 0 || t.Type == models.TokenTypeDoubleQuotedString
		if d, ok = d.AppendPart(strings.Count(t.Value, "."), delimited); !ok {
			return 0, false
		}
	}
	return d, true
}

// identifierNameDots records the dots inside the parts of ident, whose name
// starts at token from and ends before the current one, or notes a lost
// delimiter when they cannot be recorded. Fingerprints were stored without
// them, so the stable rules record nothing.
func (p *Parser) identifierNameDots(ident *ast.Identifier, from int) {
	if p.names == namesStable {
		return
	}
	d, ok := p.nameDotsBetween(from, p.currentPos)
	if !ok {
		p.noteLostDelimiterAt(ident.Pos)
	}
	ident.SetNameDots(d)
}

// joinedNameDots returns the dots inside the delimited parts of a name that its
// caller joined by hand from the tokens from from up to the current one, and
// notes a lost delimiter when they cannot be recorded. q is the name's marks.
func (p *Parser) joinedNameDots(q ast.NameQuote, from int) ast.NameDots {
	if q == 0 || p.names == namesStable {
		return 0
	}
	d, ok := p.nameDotsBetween(from, p.currentPos)
	if !ok {
		p.noteLostDelimiterAt(p.tokens[from].Start)
	}
	return d
}

// recoverNameDots returns the dots inside the delimited parts of the
// qualified name made of the tokens from from up to the current one, s."a.b",
// and withdraws the note that its delimiters were lost. It returns 0, and the
// note stays, when they cannot be recorded. Callers call it right after
// parsing a name, and only when that noted a loss not noted before, which
// almost no name does.
func (p *Parser) recoverNameDots(from int) ast.NameDots {
	if p.names == namesStable {
		return 0
	}
	d, ok := p.nameDotsBetween(from, p.currentPos)
	if !ok {
		return 0
	}
	p.hasLostDelimiter = false
	return d
}

// parseQualifiedNameQuoted parses a possibly qualified object name like
// parseQualifiedName and also returns how its parts were delimited.
func (p *Parser) parseQualifiedNameQuoted() (string, ast.NameQuote, error) {
	return p.parseQualifiedNameWithTableRules(false)
}

// isClickHouseFinalName reports whether the current token is a bare FINAL
// where ClickHouse expects an object name (FROM final, WITH final AS (...)
// SELECT * FROM db.final). FINAL is no alias there because it is the table
// modifier of FROM t FINAL, but where a name is required it can only be one.
func (p *Parser) isClickHouseFinalName() bool {
	return p.IsClickHouse() && p.isUnquotedWord("FINAL")
}

// isReservedTopName checks the dialect before inspecting the token text.
func (p *Parser) isReservedTopName() bool {
	return p.IsSQLServer() && p.isUnquotedWord("TOP")
}

func (p *Parser) parseQualifiedNameWithTableRules(table bool) (string, ast.NameQuote, error) {
	return p.parseQualifiedNameRules(table, false)
}

// parseQualifiedNameRules is parseQualifiedNameWithTableRules; target marks
// the name of the table a statement creates or writes (INSERT INTO t (a),
// CREATE TABLE t (a INT)), where a '(' follows the name and the unreserved
// words END, ROW and CURRENT of MySQL and MariaDB are names all the same. In a
// FROM item the '(' would be a table function call.
func (p *Parser) parseQualifiedNameRules(table, target bool) (string, ast.NameQuote, error) {
	return p.parseQualifiedNameOpts(table, target, true)
}

// parseQualifiedNameOpts is parseQualifiedNameRules; dashed allows the
// BigQuery dashed path (my-project.d.t) in any object name whose delimiters
// the caller keeps.
func (p *Parser) parseQualifiedNameOpts(table, target, dashed bool) (string, ast.NameQuote, error) {
	if table && p.isReservedTopName() {
		return "", 0, p.expectedError("table name (TOP is reserved in SQL Server; quote it as [top])")
	}
	if !p.isIdentifier() && !p.isNonReservedKeyword() && !(target && p.isDialectUnreservedWord()) &&
		!p.isClickHouseFinalName() && !p.isUnreservedWord() {
		return "", 0, p.expectedError("identifier")
	}
	first := p.currentToken.Token.Value
	start := p.currentLocation()
	var q ast.NameQuote
	firstQuote := p.currentIdentQuote()
	if p.nameQuoteRelevant(firstQuote) {
		q = p.appendNamePartQuoted(0, firstQuote)
	}
	bareWord := p.isBareKeywordName()
	p.advance()
	if dashed && firstQuote == 0 && p.dialectTyped == dialect.BigQuery && p.isType(models.TokenTypeMinus) {
		if dashed, ok := p.parseBigQueryDashedName(first); ok {
			// my-project.d.t: BigQuery takes the dashed form wherever it
			// reads an object path, so DDL names (DROP, TRUNCATE, ALTER
			// TABLE, CREATE VIEW, ...) get it too. It is written back bare
			// as written (BareHash), so formatting keeps the statement's
			// tokens; a tree rendered for another dialect, or with the
			// stable rules fingerprints were stored with, writes it
			// delimited, `my-project`.d.t, which BigQuery reads as the same
			// name.
			first = dashed
			if p.names == namesEngine {
				q = ast.NameQuote(0).AppendPart(false).WithBareHash(true)
			} else {
				q = ast.NameQuote(0).AppendPart(true).WithStyle('`')
			}
		}
	}
	if !p.isType(models.TokenTypePeriod) {
		if bareWord && q == 0 && (!table || target || !p.isType(models.TokenTypeLParen)) {
			q = q.WithBareHash(true) // FROM hash: written bare again. hash(...) is a call.
		}
		if p.names != namesStable && q.Part(0) && strings.IndexByte(first, '.') >= 0 {
			if strings.Count(first, ".") > ast.MaxWholeDots {
				p.noteLostDelimiterAt(start) // too many dots to mark as one token
			} else {
				q = q.WithWhole() // `project.dataset.table`: one delimited token
			}
		}
		return first, q, nil // a one-part name
	}
	if firstQuote != 0 && strings.IndexByte(first, '.') >= 0 {
		// `a.b`.c: the dot inside a delimited part cannot be told from the
		// dots between parts once the name is joined into one string.
		p.noteLostDelimiterAt(start)
	}
	var parts [maxQualifiedNameParts]string
	parts[0] = first
	n := 1

	// Check for schema.table or db.schema.table
	for p.isType(models.TokenTypePeriod) {
		p.advance() // Consume .
		if (p.isEmptyNamePart() || (p.IsSnowflake() && n == 1 && p.isType(models.TokenTypePeriod))) && n < maxQualifiedNameParts {
			// Snowflake and SQL Server db..t omit the schema.
			q = p.omittedNamePart(q)
			n++
			continue
		}
		if n == maxQualifiedNameParts {
			return "", 0, goerrors.InvalidSyntaxError(
				fmt.Sprintf("qualified name has more than %d parts", maxQualifiedNameParts),
				p.currentLocation(),
				"",
			).WithCause(errQualifiedNameTooLong)
		}
		if (table && p.isReservedTopName()) || (!p.isIdentifier() && !p.isNonReservedKeyword() && !p.isClickHouseFinalName() && !(p.duckDB() && p.isWordToken()) && !p.isNamePartWord()) {
			return "", 0, p.expectedError("identifier after .")
		}
		parts[n] = p.currentToken.Token.Value
		if quote := p.currentIdentQuote(); quote != 0 && strings.IndexByte(parts[n], '.') >= 0 {
			p.noteLostDelimiterAt(start) // see above: a dot inside a delimited part
		}
		if quote := p.currentIdentQuote(); q != 0 || p.nameQuoteRelevant(quote) {
			q = p.appendNamePartQuoted(q, quote)
		}
		bareWord = bareWord || p.isBareKeywordName()
		n++
		p.advance()
	}
	if bareWord && q == 0 {
		q = q.WithBareHash(true)
	}

	if n == 1 {
		return parts[0], q, nil
	}
	if p.tsqlNest != nil {
		// SQL Server scripts qualify most names (dbo.orders).
		return p.tsqlNest.strs.join(parts[:n], "."), q, nil
	}
	return strings.Join(parts[:n], "."), q, nil
}

// parseBigQueryDashedName extends first, the bare first part of a BigQuery
// table path just consumed, with the dashed words that follow it without
// spaces: my-project.d.t, my-table. BigQuery reads such a path as one name
// (a project or table name with dashes); with spaces around the dash it is a
// subtraction, which no FROM item can be. ok is false, with nothing
// consumed, when no dash touches the name.
func (p *Parser) parseBigQueryDashedName(first string) (string, bool) {
	var sb strings.Builder
	for p.isType(models.TokenTypeMinus) && p.tokens[p.currentPos-1].End == p.currentToken.Start {
		next := p.peekToken()
		if next.Start != p.currentToken.End || next.Token.Quote != 0 || !isPlainWord(next.Token.Value) {
			break
		}
		if sb.Len() == 0 {
			sb.WriteString(first)
		}
		sb.WriteByte('-')
		sb.WriteString(next.Token.Value)
		p.advance() // -
		p.advance() // word
	}
	if sb.Len() == 0 {
		return first, false
	}
	return sb.String(), true
}

// isPlainWord reports whether s is a non-empty run of ASCII letters, digits
// and underscores.
func isPlainWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// appendBarePart is q.AppendPart(false) for a part that is not delimited (an
// empty part or a trailing *), noting a delimiter the capacity cannot keep.
func (p *Parser) appendBarePart(q ast.NameQuote) ast.NameQuote {
	if q.DropsOnAppend() {
		p.noteLostDelimiter()
	}
	return q.AppendPart(false)
}

// noteLostDelimiter records that the name being parsed has a delimited first
// part whose delimiters cannot be kept (see ast.AST.NoteLostNameDelimiter).
func (p *Parser) noteLostDelimiter() {
	p.noteLostDelimiterAt(p.currentLocation())
}

// noteLostDelimiterAt is noteLostDelimiter for a name that starts at loc.
func (p *Parser) noteLostDelimiterAt(loc models.Location) {
	if !p.hasLostDelimiter {
		p.lostDelimiter, p.hasLostDelimiter = loc, true
	}
}

// nameQuoteList returns qs with q appended at index i, allocating the slice
// only once some name in the list records a NameQuote.
func nameQuoteList(qs []ast.NameQuote, i int, q ast.NameQuote) []ast.NameQuote {
	if q == 0 && qs == nil {
		return nil
	}
	for len(qs) < i {
		qs = append(qs, 0)
	}
	return append(qs, q)
}

// nameQuoteAt returns qs[i], or the zero NameQuote when qs is too short.
func nameQuoteAt(qs []ast.NameQuote, i int) ast.NameQuote {
	if i < len(qs) {
		return qs[i]
	}
	return 0
}

// currentColumnIdent returns the current token as a single-part column name
// (an INSERT column, a JOIN USING column, an ON CONFLICT target), recording
// how it was delimited. It does not advance.
func (p *Parser) currentColumnIdent() *ast.Identifier {
	q := p.currentIdentQuote()
	return &ast.Identifier{
		Name:       p.currentToken.Token.Value,
		Pos:        p.currentLocation(),
		Quoted:     q == '"',
		QuoteStyle: q,
		// A reserved word written bare (SET offset = 1) stays bare.
		Quotes: p.aliasNameQuoteOf(q),
	}
}

// recordUnicodeIdentifiers captures spelling only for statements that need it.
func (p *Parser) recordUnicodeIdentifiers(tree *ast.AST, start, end int) {
	hasUnicode := false
	tokens := p.tokens[start:end]
	for i := range tokens {
		// The quote, which the tokenizer sets to '"' for U&"name", is in the
		// token itself: reading Word for every token would be a cache miss each.
		if t := &tokens[i].Token; t.Quote == '"' && t.Word != nil && t.Word.QuoteStyle == 'U' {
			hasUnicode = true
			break
		}
	}
	if !hasUnicode {
		return
	}
	var names []ast.UnicodeIdentifierSpelling
	for i := start; i < end; i++ {
		tok := p.tokens[i].Token
		if tok.Type != models.TokenTypeIdentifier && tok.Type != models.TokenTypeDoubleQuotedString {
			continue
		}
		raw := ""
		if tok.Word != nil && tok.Word.QuoteStyle == 'U' {
			raw = tok.Word.Value
		}
		quoted := (tok.Quote == '"' || tok.Type == models.TokenTypeDoubleQuotedString) && p.delimitedNameMustStayQuoted(tok.Value, '"')
		names = append(names, ast.UnicodeIdentifierSpelling{Name: tok.Value, Spelling: raw, Quoted: quoted})
	}
	if tree.UnicodeIdentifiers == nil {
		tree.UnicodeIdentifiers = make(map[int][]ast.UnicodeIdentifierSpelling)
	}
	tree.UnicodeIdentifiers[len(tree.Statements)-1] = names
}

// doubleQuoteMayBeString reports whether the dialect can read a lone
// double-quoted token as a string literal: MySQL and MariaDB (unless
// ANSI_QUOTES is set), SQLite (its double-quoted string fallback) and
// BigQuery. The formatter keeps the quotes of such a token.
func (p *Parser) doubleQuoteMayBeString() bool {
	if p.names == namesStable {
		return false
	}
	switch keywords.SQLDialect(p.dialect) {
	case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectSQLite, keywords.DialectBigQuery:
		return true
	}
	return false
}
