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

// Package parser - ddl_table_constraints.go
// Table-level constraints and index elements of CREATE TABLE: PRIMARY KEY
// [CLUSTERED], UNIQUE [KEY|INDEX] [name], FOREIGN KEY, CHECK, MySQL
// KEY / INDEX / FULLTEXT / SPATIAL (including functional key parts),
// ClickHouse INDEX ... TYPE ... GRANULARITY / PROJECTION / ASSUME and the
// PostgreSQL LIKE source INCLUDING ... element.

package parser

import (
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// tableConstraintStartTypes holds the token types that start a table
// constraint in every dialect.
var tableConstraintStartTypes = newTokenTypeSet(models.TokenTypePrimary, models.TokenTypeForeign,
	models.TokenTypeUnique, models.TokenTypeCheck, models.TokenTypeConstraint)

// isTableConstraintStart reports whether the current token starts a table
// constraint or index element rather than a column definition.
func (p *Parser) isTableConstraintStart() bool {
	if tableConstraintStartTypes.has(p.currentToken.Token.Type) {
		return !p.clickHouseCheckColumn()
	}
	return p.excludeAhead() || p.isTableElementStart()
}

// clickHouseCheckColumn reports whether CHECK is the name of a ClickHouse
// column (check UInt32). The server reads it as a name everywhere but after
// CONSTRAINT name. An expression such as CHECK a > 0 stays a constraint.
func (p *Parser) clickHouseCheckColumn() bool {
	if !p.isType(models.TokenTypeCheck) || p.dialectTyped != dialect.ClickHouse || p.names == namesStable {
		return false
	}
	next := p.peekToken().Token
	// These modifiers also introduce a column with an inferred type.
	if next.Type == models.TokenTypeDefault || next.Quote == 0 &&
		(p.peekValueIs(1, "ALIAS") || p.peekValueIs(1, "MATERIALIZED") || p.peekValueIs(1, "EPHEMERAL")) {
		return true
	}
	if next.Word == nil && next.Type != models.TokenTypeIdentifier {
		return false
	}
	i := 2
	if p.peekTypeAt(i) == models.TokenTypeLParen { // Array(UInt8)
		for depth := 0; ; i++ {
			t := p.peekTypeAt(i)
			if t == models.TokenTypeEOF || t == models.TokenTypeUnknown { // past the end
				return false
			}
			if t == models.TokenTypeLParen {
				depth++
			} else if t == models.TokenTypeRParen {
				if depth--; depth == 0 {
					i++
					break
				}
			}
		}
	}
	switch p.peekTypeAt(i) {
	case models.TokenTypeComma, models.TokenTypeRParen, models.TokenTypeDefault, models.TokenTypeNull, models.TokenTypePrimary:
		return true
	case models.TokenTypeNot:
		return p.peekTypeAt(i+1) == models.TokenTypeNull
	}
	for _, w := range [...]string{"MATERIALIZED", "ALIAS", "EPHEMERAL", "CODEC", "TTL", "COMMENT", "STATISTICS"} {
		if p.peekValueIs(i, w) {
			return true
		}
	}
	return false
}

// isTableElementStart reports whether the current token starts an element
// that is not a CONSTRAINT: a MySQL KEY / INDEX / FULLTEXT / SPATIAL index, a
// ClickHouse INDEX or PROJECTION, or LIKE source_table. They are gated by
// dialect because several are legal column names elsewhere (SQLite
// "key TEXT").
func (p *Parser) isTableElementStart() bool {
	if p.isQuotedIdentifierToken() {
		return false
	}
	switch p.dialectTyped {
	case dialect.MySQL, dialect.MariaDB:
		switch {
		case p.isAnyType(models.TokenTypeKey, models.TokenTypeIndex):
			// KEY (cols), KEY name (cols), KEY name USING m (cols). A KEY or
			// INDEX followed by a type and no "(" is an old-style column
			// that happens to be called key.
			next := p.peekToken().Token
			return next.Type == models.TokenTypeLParen ||
				(next.Value != "" && (p.peekAt(2).Token.Type == models.TokenTypeLParen || p.peekValueIs(2, "USING")))
		case p.isUnquotedWord("FULLTEXT") || p.isUnquotedWord("SPATIAL") || p.mariaVectorIndex():
			next := p.peekToken().Token
			return next.Type == models.TokenTypeKey || next.Type == models.TokenTypeIndex ||
				next.Type == models.TokenTypeLParen || p.peekAt(2).Token.Type == models.TokenTypeLParen
		}
	case dialect.ClickHouse:
		switch {
		case p.isType(models.TokenTypeIndex) || p.isUnquotedWord("INDEX"):
			return p.clickHouseIndexAhead()
		case p.isUnquotedWord("PROJECTION"):
			// PROJECTION name (SELECT ...); "projection FixedString(16)" is
			// a column.
			return p.peekAt(2).Token.Type == models.TokenTypeLParen && p.peekValueIs(3, "SELECT")
		}
	}
	if !p.isType(models.TokenTypeLike) {
		return false
	}
	if p.dialectTyped == dialect.Generic {
		return p.genericLikeElementAhead()
	}
	return p.dialectAllows(dialect.PostgreSQL, dialect.Redshift, dialect.MySQL, dialect.MariaDB)
}

// genericLikeElementAhead decides, for the generic dialect only, whether the
// LIKE at the current token starts a LIKE source_table element or a column
// that is called like (SQLite and others allow that name). It is an element
// when a possibly qualified name follows and then INCLUDING, EXCLUDING, a
// comma or the closing parenthesis; a single name that is a data type
// (like INT, b INT) stays a column, as it was before LIKE elements existed
// under generic.
func (p *Parser) genericLikeElementAhead() bool {
	i, parts := 1, 0
	for {
		t := p.peekAt(i).Token
		if t.Value == "" && t.Quote == 0 {
			return false
		}
		if t.Type == models.TokenTypeSingleQuotedString || t.Type == models.TokenTypeString {
			return false
		}
		parts++
		i++
		if p.peekAt(i).Token.Type != models.TokenTypePeriod {
			break
		}
		i++
	}
	next := p.peekAt(i).Token
	switch {
	case next.Quote == 0 && (strings.EqualFold(next.Value, "INCLUDING") || strings.EqualFold(next.Value, "EXCLUDING")):
		return true
	case next.Type == models.TokenTypeComma || next.Type == models.TokenTypeRParen:
		first := p.peekAt(1).Token
		return parts > 1 || first.Quote != 0 || !isDataTypeKeywordToken(first)
	}
	return false
}

// clickHouseIndexAhead reports whether the INDEX at the current token is a
// ClickHouse data-skipping index (INDEX name expr TYPE t ...) rather than a
// column called "index": a TYPE word appears before the next top-level comma
// or the closing parenthesis.
func (p *Parser) clickHouseIndexAhead() bool {
	depth := 0
	for i := 1; ; i++ {
		t := p.peekAt(i)
		switch t.Token.Type {
		case models.TokenTypeEOF, models.TokenTypeSemicolon:
			return false
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			if depth == 0 {
				return false
			}
			depth--
		case models.TokenTypeComma:
			if depth == 0 {
				return false
			}
		}
		if t.Token.Type == models.TokenTypeUnknown && t.Token.Value == "" {
			return false
		}
		if depth == 0 && i >= 2 && t.Token.Quote == 0 && equalsUpper(t.Token.Value, "TYPE") {
			switch t.Token.Type {
			case models.TokenTypeString, models.TokenTypeSingleQuotedString,
				models.TokenTypeDoubleQuotedString, models.TokenTypeDollarQuotedString:
				// A 'type' literal (DEFAULT 'type') is not the TYPE keyword.
			default:
				return true
			}
		}
	}
}

// parseTableConstraintMode parses a table constraint (PRIMARY KEY, FOREIGN
// KEY, UNIQUE, CHECK) or one of the index elements listed above. tail says
// whether the characteristics after the constraint (NOT VALID, NO INHERIT,
// INCLUDE, USING INDEX, ON CONFLICT, ENABLE / DISABLE, index options, ...)
// are parsed into the AST. ALTER TABLE ADD CONSTRAINT passes false and keeps
// them as written (AlterTableOperation.ConstraintSuffix); only DEFERRABLE is
// parsed.
func (p *Parser) parseTableConstraintMode(tail bool) (*ast.TableConstraint, error) {
	constraint := &ast.TableConstraint{}
	if err := p.parseTableConstraintInto(constraint, tail); err != nil {
		return nil, err
	}
	return constraint, nil
}

// parseTableConstraintInto is parseTableConstraintMode writing into
// constraint, a zero value the caller owns, so CREATE TABLE can parse a
// constraint without a heap object of its own.
func (p *Parser) parseTableConstraintInto(constraint *ast.TableConstraint, tail bool) error {
	// Check for optional CONSTRAINT keyword (may already be consumed by caller)
	named := false
	if p.isType(models.TokenTypeConstraint) {
		p.advance() // Consume CONSTRAINT
		named = true
	}

	if !named && p.isTableElementStart() {
		return p.parseTableElement(constraint)
	}

	// Check for optional constraint name (identifier that isn't a constraint type keyword)
	// Constraint name comes before the constraint type (PRIMARY, FOREIGN, UNIQUE, CHECK).
	// A double-quoted name is accepted too: SQL Server keeps "x y" as a
	// DOUBLE_QUOTED_STRING token, and the renderer writes such names quoted.
	if p.isIdentifier() && !p.excludeAhead() &&
		!p.isAnyType(models.TokenTypePrimary, models.TokenTypeForeign, models.TokenTypeUnique, models.TokenTypeCheck) {
		constraint.Name = p.currentToken.Token.Value
		constraint.NameQuote = p.currentNameQuote()
		p.advance()
	}

	// PostgreSQL EXCLUDE [USING method] (element WITH operator, ...)
	if p.excludeAhead() {
		return p.parseExcludeConstraint(constraint)
	}

	// PRIMARY KEY [CLUSTERED] (column_list)
	if p.isType(models.TokenTypePrimary) {
		p.advance() // Consume PRIMARY
		if !p.isType(models.TokenTypeKey) {
			return p.expectedError("KEY after PRIMARY")
		}
		p.advance() // Consume KEY
		constraint.Type = "PRIMARY KEY"
		constraint.Cluster = p.parseClusterKeyword()
		p.parseIndexMethod(constraint)
		if err := p.parseKeyPartsOrUsingIndex(constraint); err != nil {
			return err
		}
		p.parseIndexMethod(constraint)
		if err := p.finishTableConstraint(constraint, tail); err != nil {
			return err
		}
		return nil
	}

	// FOREIGN KEY (column_list) REFERENCES table(column_list)
	if p.isType(models.TokenTypeForeign) {
		p.advance() // Consume FOREIGN
		if !p.isType(models.TokenTypeKey) {
			return p.expectedError("KEY after FOREIGN")
		}
		p.advance() // Consume KEY
		constraint.Type = "FOREIGN KEY"

		// Parse column list
		columns, columnQuotes, err := p.parseConstraintColumnListQuoted()
		if err != nil {
			return err
		}
		constraint.Columns = columns
		constraint.ColumnQuotes = columnQuotes

		// Expect REFERENCES
		if !p.isType(models.TokenTypeReferences) {
			return p.expectedError("REFERENCES after FOREIGN KEY columns")
		}
		p.advance() // Consume REFERENCES

		// Parse referenced table (supports quoted and schema-qualified names)
		if !p.isIdentifier() {
			return p.expectedError("table name after REFERENCES")
		}
		from, noted := p.currentPos, p.hasLostDelimiter
		refTable, refTableQuote, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return err
		}
		refDef := &ast.ReferenceDefinition{Table: refTable, TableQuote: refTableQuote}
		if p.hasLostDelimiter != noted {
			refDef.SetTableDots(p.recoverNameDots(from))
		}

		// Parse optional referenced column list
		if p.isType(models.TokenTypeLParen) {
			refColumns, refColumnQuotes, err := p.parseConstraintColumnListQuoted()
			if err != nil {
				return err
			}
			refDef.Columns = refColumns
			refDef.ColumnQuotes = refColumnQuotes
		}

		// Parse optional MATCH and ON DELETE/UPDATE
		if err := p.parseReferenceTail(refDef); err != nil {
			return err
		}
		constraint.References = refDef
		if err := p.finishTableConstraint(constraint, tail); err != nil {
			return err
		}
		return nil
	}

	// UNIQUE [KEY | INDEX] [index_name] [CLUSTERED] (column_list)
	if p.isType(models.TokenTypeUnique) {
		p.advance() // Consume UNIQUE
		constraint.Type = "UNIQUE"
		if kw := p.postgresNullTreatment(); kw != "" {
			constraint.Keyword = kw
		} else {
			p.parseIndexHead(constraint)
		}
		constraint.Cluster = p.parseClusterKeyword()
		if err := p.parseKeyPartsOrUsingIndex(constraint); err != nil {
			return err
		}
		p.parseIndexMethod(constraint)
		if err := p.finishTableConstraint(constraint, tail); err != nil {
			return err
		}
		return nil
	}

	// CHECK (expression); ClickHouse also accepts CHECK expression
	if p.isType(models.TokenTypeCheck) {
		p.advance() // Consume CHECK
		constraint.Type = "CHECK"

		if p.dialectTyped == dialect.ClickHouse {
			expr, err := p.parseExpression()
			if err != nil {
				return err
			}
			// CHECK (expr) keeps the expression without the parentheses the
			// renderer writes back; any other expression is written bare,
			// as in the source (CHECK a > 0, CHECK (a > 0) AND a < 9).
			if paren, ok := expr.(*ast.ParenthesizedExpression); ok && paren.Expr != nil {
				constraint.Check = paren.Expr
			} else {
				constraint.Check = expr
				constraint.CheckBare = true
			}
			return nil
		}

		if !p.isType(models.TokenTypeLParen) {
			return p.expectedError("( after CHECK")
		}
		p.advance() // Consume (

		expr, err := p.parseExpression()
		if err != nil {
			return err
		}
		constraint.Check = expr

		if !p.isType(models.TokenTypeRParen) {
			return p.expectedError(") after CHECK expression")
		}
		p.advance() // Consume )
		if err := p.finishTableConstraint(constraint, tail); err != nil {
			return err
		}
		return nil
	}

	// ClickHouse: CONSTRAINT name ASSUME expression
	if p.dialectTyped == dialect.ClickHouse && p.isUnquotedWord("ASSUME") {
		p.advance() // Consume ASSUME
		constraint.Type = "ASSUME"
		expr, err := p.parseExpression()
		if err != nil {
			return err
		}
		constraint.Check = expr
		return nil
	}

	return p.expectedError("constraint name or constraint type (PRIMARY KEY, FOREIGN KEY, UNIQUE, CHECK)")
}

// parseIndexMethod consumes an optional USING BTREE | HASH | RTREE.
func (p *Parser) parseIndexMethod(tc *ast.TableConstraint) {
	if !p.isUnquotedWord("USING") || !p.dialectAllows(dialect.MySQL, dialect.MariaDB) {
		return
	}
	next := p.peekToken().Token.Value
	for _, m := range [...]string{"BTREE", "HASH", "RTREE"} {
		if equalsUpper(next, m) {
			p.advance() // Consume USING
			tc.Using = m
			p.advance()
			return
		}
	}
}

// parseIndexHead consumes the optional KEY / INDEX word, the index name and
// the index method that precede the key parts of UNIQUE and MySQL index
// elements.
func (p *Parser) parseIndexHead(tc *ast.TableConstraint) {
	if p.isAnyType(models.TokenTypeKey, models.TokenTypeIndex) && p.dialectAllows(dialect.MySQL, dialect.MariaDB) {
		tc.Keyword = strings.ToUpper(p.currentToken.Token.Value)
		p.advance()
	}
	if tc.Keyword != "" && p.isWordToken() && !p.isType(models.TokenTypeLParen) &&
		!p.isUnquotedWord("USING") {
		tc.IndexName = p.currentToken.Token.Value
		tc.IndexNameQuote = p.currentNameQuote()
		p.advance()
	}
	p.parseIndexMethod(tc)
}

// parseKeyParts parses the parenthesised key part list of PRIMARY KEY,
// UNIQUE and the index elements. A part is a column name with an optional
// prefix length and ASC / DESC, or "(expression)" for a functional key part.
func (p *Parser) parseKeyParts(tc *ast.TableConstraint) error {
	if !p.isType(models.TokenTypeLParen) {
		return p.expectedError("( for column list")
	}
	p.advance() // Consume (

	var (
		names    []string
		quotes   []ast.NameQuote
		suffixes []string         // nil until a part has one
		exprs    []ast.Expression // nil until a part is functional
	)
	for {
		var (
			name   string
			suffix string
			expr   ast.Expression
		)
		if p.isType(models.TokenTypeLParen) && p.dialectAllows(dialect.MySQL, dialect.MariaDB) {
			p.advance() // Consume (
			e, err := p.parseIndexKeyExpression()
			if err != nil {
				return err
			}
			if !p.isType(models.TokenTypeRParen) {
				return p.expectedError(") after functional key part")
			}
			p.advance() // Consume )
			expr = e
		} else {
			if !p.isIdentifier() && !p.isWordToken() {
				return p.expectedError("column name")
			}
			name = p.currentToken.Token.Value
			quotes = nameQuoteList(quotes, len(names), p.aliasNameQuote())
			p.advance()
			if p.isType(models.TokenTypeLParen) && p.peekTypeAt(1) == models.TokenTypeNumber &&
				p.peekTypeAt(2) == models.TokenTypeRParen {
				suffix = "(" + p.peekAt(1).Token.Value + ")"
				p.advance()
				p.advance()
				p.advance()
			}
			if p.isUnquotedWord("WITHOUT") && p.peekValueIs(1, "OVERLAPS") && (p.dialectAllows(dialect.MariaDB) || p.IsPostgreSQL() && (tc.Type == "PRIMARY KEY" || tc.Type == "UNIQUE") && p.peekTypeAt(2) == models.TokenTypeRParen) {
				// PostgreSQL temporal keys and MariaDB application-time periods: PRIMARY KEY (a, p WITHOUT OVERLAPS).
				p.advance() // Consume WITHOUT
				p.advance() // Consume OVERLAPS
				suffix = "WITHOUT OVERLAPS"
			} else if p.isUnquotedWord("ASC") || p.isUnquotedWord("DESC") || p.isType(models.TokenTypeAsc) || p.isType(models.TokenTypeDesc) {
				if suffix != "" {
					suffix += " "
				}
				suffix += strings.ToUpper(p.currentToken.Token.Value)
				p.advance()
			}
		}
		names = append(names, name)
		if suffix != "" || suffixes != nil {
			suffixes = appendAt(suffixes, len(names)-1, suffix)
		}
		if expr != nil || exprs != nil {
			exprs = appendAt(exprs, len(names)-1, expr)
		}
		if p.isType(models.TokenTypeComma) {
			p.advance()
			continue
		}
		break
	}
	if !p.isType(models.TokenTypeRParen) {
		return p.expectedError(") after column list")
	}
	p.advance() // Consume )

	if exprs == nil {
		tc.Columns = names
		tc.ColumnQuotes = quotes
		tc.ColumnSuffix = suffixes
		return nil
	}
	// A functional index keeps every part, in order, as an expression: the
	// plain columns as identifiers. A prefix length or sort order on a plain
	// column of such an index has no place to go.
	if suffixes != nil {
		return p.expectedError("a functional key part list without column prefix lengths or sort orders")
	}
	for i, e := range exprs {
		if e != nil {
			continue
		}
		exprs[i] = &ast.Identifier{Name: names[i], Quotes: nameQuoteAt(quotes, i)}
	}
	tc.Exprs = exprs
	return nil
}

// appendAt returns s with v at index i, after zero values up to there.
func appendAt[T any](s []T, i int, v T) []T {
	for len(s) < i {
		var zero T
		s = append(s, zero)
	}
	return append(s, v)
}

// parseTableElement parses an index element that is not a CONSTRAINT; the
// current token is the one isTableElementStart recognised.
func (p *Parser) parseTableElement(tc *ast.TableConstraint) error {
	switch {
	case p.isType(models.TokenTypeLike):
		return p.parseLikeElement(tc)

	case p.dialectTyped == dialect.ClickHouse && p.isUnquotedWord("PROJECTION"):
		p.advance() // Consume PROJECTION
		tc.Type = "PROJECTION"
		tc.IndexName = p.currentToken.Token.Value
		tc.IndexNameQuote = p.currentNameQuote()
		p.advance()
		body, err := p.parseTypeArgsString()
		if err != nil {
			return err
		}
		tc.Text = body
		return nil

	case p.dialectTyped == dialect.ClickHouse:
		return p.parseClickHouseIndex(tc)

	case p.isUnquotedWord("FULLTEXT") || p.isUnquotedWord("SPATIAL") || p.mariaVectorIndex():
		tc.Type = strings.ToUpper(p.currentToken.Token.Value)
		p.advance()
		p.parseIndexHead(tc)
		if tc.Keyword == "" && p.isWordToken() && !p.isType(models.TokenTypeLParen) {
			tc.IndexName = p.currentToken.Token.Value
			tc.IndexNameQuote = p.currentNameQuote()
			p.advance()
		}

	default: // MySQL KEY / INDEX
		tc.Type = strings.ToUpper(p.currentToken.Token.Value)
		p.advance()
		p.parseIndexMethod(tc)
		if p.isWordToken() && !p.isType(models.TokenTypeLParen) && !p.isUnquotedWord("USING") {
			tc.IndexName = p.currentToken.Token.Value
			tc.IndexNameQuote = p.currentNameQuote()
			p.advance()
		}
		p.parseIndexMethod(tc)
	}
	if err := p.parseKeyParts(tc); err != nil {
		return err
	}
	p.parseIndexMethod(tc)
	if tc.Type == "VECTOR" {
		return p.mariaVectorOptions(tc)
	}
	tail, err := p.parseConstraintTail(tc.Tail, tc, tc.Type, nil)
	if err != nil {
		return err
	}
	tc.Tail = tail
	return nil
}

// parseClickHouseIndex parses INDEX name expr TYPE type[(args)] [GRANULARITY n].
func (p *Parser) parseClickHouseIndex(tc *ast.TableConstraint) error {
	p.advance() // Consume INDEX
	tc.Type = "INDEX"
	if !p.isIdentifier() && !p.isWordToken() {
		return p.expectedError("index name")
	}
	tc.IndexName = p.currentToken.Token.Value
	tc.IndexNameQuote = p.currentNameQuote()
	p.advance()
	expr, err := p.parseExpression()
	if err != nil {
		return err
	}
	tc.Exprs = []ast.Expression{expr}
	if !p.isUnquotedWord("TYPE") {
		return p.expectedError("TYPE after index expression")
	}
	p.advance() // Consume TYPE
	if !p.isWordToken() {
		return p.expectedError("index type")
	}
	text := p.currentToken.Token.Value
	p.advance()
	if p.isType(models.TokenTypeLParen) {
		args, err := p.parseTypeArgsString()
		if err != nil {
			return err
		}
		text += args
	}
	tc.Text = text
	if p.isUnquotedWord("GRANULARITY") {
		p.advance() // Consume GRANULARITY
		if !p.isType(models.TokenTypeNumber) {
			return p.expectedError("number after GRANULARITY")
		}
		tc.Granularity = p.currentToken.Token.Value
		p.advance()
	}
	return nil
}

// parseLikeElement parses LIKE source_table [{INCLUDING | EXCLUDING} option]...
func (p *Parser) parseLikeElement(tc *ast.TableConstraint) error {
	p.advance() // Consume LIKE
	tc.Type = "LIKE"
	from := p.currentPos
	var sb strings.Builder
	var q ast.NameQuote
	for {
		if !p.isIdentifier() && !p.isWordToken() {
			return p.expectedError("table name after LIKE")
		}
		sb.WriteString(p.currentToken.Token.Value)
		q = p.appendNamePart(q)
		p.advance()
		if !p.isType(models.TokenTypePeriod) {
			break
		}
		sb.WriteByte('.')
		p.advance()
	}
	tc.LikeTable = sb.String()
	tc.LikeTableQuote = q
	tc.SetLikeTableDots(p.joinedNameDots(q, from))
	for p.isUnquotedWord("INCLUDING") || p.isUnquotedWord("EXCLUDING") {
		verb := strings.ToUpper(p.currentToken.Token.Value)
		p.advance()
		if !p.isWordToken() {
			return p.expectedError("option after " + verb)
		}
		tc.LikeOptions = append(tc.LikeOptions, verb+" "+strings.ToUpper(p.currentToken.Token.Value))
		p.advance()
	}
	return nil
}

// finishTableConstraint parses what follows the body of a table constraint:
// the full characteristics tail, or only DEFERRABLE / INITIALLY when tail is
// false (see parseTableConstraintMode).
func (p *Parser) finishTableConstraint(tc *ast.TableConstraint, tail bool) error {
	if !tail {
		tc.Deferrable = p.parseDeferrableClause()
		return nil
	}
	t, err := p.parseConstraintTail(tc.Tail, tc, tc.Type, &tc.Deferrable)
	if err != nil {
		return err
	}
	tc.Tail = t
	return nil
}

// parseKeyPartsOrUsingIndex parses the key parts of PRIMARY KEY / UNIQUE, or
// PostgreSQL's "USING INDEX name" that promotes an existing index instead.
func (p *Parser) parseKeyPartsOrUsingIndex(tc *ast.TableConstraint) error {
	if p.isUnquotedWord("USING") && p.peekValueIs(1, "INDEX") && p.dialectAllows(dialect.PostgreSQL) {
		u, err := p.parseUsingIndex()
		if err != nil {
			return err
		}
		if u.Name == "" {
			return p.expectedError("index name after USING INDEX")
		}
		tc.Tail = &ast.ConstraintTail{UsingIndex: u}
		return nil
	}
	return p.parseKeyParts(tc)
}

// excludeAhead reports whether the current token starts a PostgreSQL EXCLUDE
// constraint: EXCLUDE followed by USING or "(".
func (p *Parser) excludeAhead() bool {
	if !p.isUnquotedWord("EXCLUDE") || !p.dialectAllows(dialect.PostgreSQL) {
		return false
	}
	return p.peekValueIs(1, "USING") || p.peekAt(1).Token.Type == models.TokenTypeLParen
}

// parseExcludeConstraint parses EXCLUDE [USING method] (element WITH
// operator, ...) [INCLUDE (cols)] [WITH (params)] [USING INDEX TABLESPACE t]
// [WHERE (predicate)] [DEFERRABLE ...]. The current token is EXCLUDE.
func (p *Parser) parseExcludeConstraint(tc *ast.TableConstraint) error {
	p.advance() // Consume EXCLUDE
	tc.Type = "EXCLUDE"
	ex := &ast.ExcludeConstraint{}
	tc.Exclude = ex
	if p.isUnquotedWord("USING") {
		p.advance() // Consume USING
		if !p.isWordToken() {
			return p.expectedError("index method after USING")
		}
		ex.AccessMethod = p.currentToken.Token.Value
		p.advance()
	}
	if !p.isType(models.TokenTypeLParen) {
		return p.expectedError("( after EXCLUDE")
	}
	p.advance() // Consume (
	for {
		elem, err := p.parseExcludeElement()
		if err != nil {
			return err
		}
		ex.Elems = append(ex.Elems, elem)
		if p.isType(models.TokenTypeComma) {
			p.advance()
			continue
		}
		break
	}
	if !p.isType(models.TokenTypeRParen) {
		return p.expectedError(") after EXCLUDE elements")
	}
	p.advance() // Consume )
	if err := p.finishTableConstraint(tc, true); err != nil {
		return err
	}
	return nil
}

// parseExcludeElement parses "{column | (expression)} [opclass] [ASC | DESC]
// [NULLS FIRST | LAST] WITH operator".
func (p *Parser) parseExcludeElement() (ast.ExcludeElement, error) {
	var elem ast.ExcludeElement
	if p.isType(models.TokenTypeLParen) {
		p.advance() // Consume (
		e, err := p.parseExpression()
		if err != nil {
			return elem, err
		}
		if !p.isType(models.TokenTypeRParen) {
			return elem, p.expectedError(") after EXCLUDE expression")
		}
		p.advance() // Consume )
		elem.Expr = e
	} else {
		if !p.isIdentifier() && !p.isWordToken() {
			return elem, p.expectedError("column name or (expression) in EXCLUDE")
		}
		elem.Expr = &ast.Identifier{Name: p.currentToken.Token.Value, Quotes: p.currentNameQuote()}
		p.advance()
	}
	var words []string
	for !p.isType(models.TokenTypeWith) && !p.isUnquotedWord("WITH") {
		if !p.isWordToken() && !p.isAnyType(models.TokenTypeAsc, models.TokenTypeDesc) {
			return elem, p.expectedError("WITH operator in EXCLUDE element")
		}
		words = append(words, p.currentToken.Token.Value)
		p.advance()
	}
	elem.Suffix = strings.Join(words, " ")
	p.advance() // Consume WITH
	var op strings.Builder
	if p.isUnquotedWord("OPERATOR") && p.peekAt(1).Token.Type == models.TokenTypeLParen {
		// OPERATOR(schema.op)
		op.WriteString("OPERATOR(")
		p.advance() // Consume OPERATOR
		p.advance() // Consume (
		for !p.isType(models.TokenTypeRParen) {
			v := p.currentToken.Token.Value
			if v == "" || p.isAnyType(models.TokenTypeEOF, models.TokenTypeComma, models.TokenTypeLParen) || p.isStringLiteral() {
				return elem, p.expectedError(") after OPERATOR(...")
			}
			op.WriteString(v)
			p.advance()
		}
		p.advance() // Consume )
		op.WriteString(")")
	} else {
		// A multi-character operator is one run of adjacent tokens; a gap
		// would otherwise be closed up and change the operator.
		var prevEnd models.Location
		for !p.isAnyType(models.TokenTypeComma, models.TokenTypeRParen, models.TokenTypeEOF) {
			v := p.currentToken.Token.Value
			if v == "" || p.isWordToken() || p.isStringLiteral() {
				return elem, p.expectedError("operator after WITH")
			}
			if op.Len() > 0 && p.currentToken.Start != prevEnd {
				return elem, p.expectedError("single operator after WITH")
			}
			op.WriteString(v)
			prevEnd = p.currentToken.End
			p.advance()
		}
	}
	if op.Len() == 0 {
		return elem, p.expectedError("operator after WITH")
	}
	elem.Op = op.String()
	return elem, nil
}

// parseUsingIndex parses "USING INDEX [name | TABLESPACE ts | (text)]". The
// current token is USING.
func (p *Parser) parseUsingIndex() (*ast.ConstraintUsingIndex, error) {
	p.advance() // Consume USING
	p.advance() // Consume INDEX
	u := &ast.ConstraintUsingIndex{}
	switch {
	case p.isUnquotedWord("TABLESPACE"):
		p.advance() // Consume TABLESPACE
		if !p.isIdentifier() && !p.isWordToken() {
			return nil, p.expectedError("tablespace name")
		}
		u.Tablespace = p.currentToken.Token.Value
		u.TablespaceQuote = p.currentNameQuote()
		p.advance()
	case p.isType(models.TokenTypeLParen):
		args, err := p.parseTypeArgsString()
		if err != nil {
			return nil, err
		}
		u.Args = args
	case p.isIdentifier() && !p.isConstraintTailWord():
		from, noted := p.currentPos, p.hasLostDelimiter
		name, q, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return nil, err
		}
		u.Name, u.NameQuote = name, q
		if p.hasLostDelimiter != noted {
			u.SetNameDots(p.recoverNameDots(from))
		}
	}
	return u, nil
}

// isConstraintTailWord reports whether the current unquoted word starts a
// constraint characteristic rather than naming something.
func (p *Parser) isConstraintTailWord() bool {
	if p.isQuotedIdentifierToken() {
		return false
	}
	for _, w := range [...]string{
		"ENABLE", "DISABLE", "VALIDATE", "NOVALIDATE", "RELY", "NORELY", "DEFERRABLE",
		"INITIALLY", "INCLUDE", "EXCEPTIONS", "ENFORCED",
	} {
		if p.isUnquotedWord(w) {
			return true
		}
	}
	return false
}

// parseConstraintTail parses the characteristics that follow a column or
// table constraint, in any order, into t (allocated on first use) and, for a
// table constraint, tc.Deferrable (deferrable is nil for a column constraint,
// whose DEFERRABLE clauses are constraints of their own). tc is nil for a
// column constraint. It returns nil when t is nil and nothing was written.
func (p *Parser) parseConstraintTail(t *ast.ConstraintTail, tc *ast.TableConstraint, kind string, deferrable *string) (*ast.ConstraintTail, error) {
	// Most constraints end the element: no characteristic (nor DEFERRABLE /
	// INITIALLY) starts with these tokens, so skip the checks below.
	switch p.currentToken.Token.Type {
	case models.TokenTypeComma, models.TokenTypeRParen, models.TokenTypeSemicolon, models.TokenTypeEOF:
		return t, nil
	}
	isKey := kind == "PRIMARY KEY" || kind == "UNIQUE"
	isCheck := kind == "CHECK"
	get := func() *ast.ConstraintTail {
		if t == nil {
			t = &ast.ConstraintTail{}
		}
		return t
	}
	addState := func(w string) {
		tl := get()
		if tl.State != "" {
			tl.State += " "
		}
		tl.State += w
	}
	for {
		if deferrable != nil {
			if d := p.parseDeferrableClause(); d != "" {
				if *deferrable != "" {
					*deferrable += " "
				}
				*deferrable += d
				continue
			}
		}
		switch {
		case (isCheck || tc != nil && kind == "FOREIGN KEY") && p.isType(models.TokenTypeNot) &&
			p.peekValueIs(1, "VALID") && p.dialectAllows(dialect.PostgreSQL):
			p.advance() // Consume NOT
			p.advance() // Consume VALID
			if t != nil && t.NotValid {
				return nil, p.duplicateClauseError("NOT VALID")
			}
			get().NotValid = true

		case isCheck && p.isUnquotedWord("NO") && p.peekValueIs(1, "INHERIT") && p.dialectAllows(dialect.PostgreSQL):
			p.advance() // Consume NO
			p.advance() // Consume INHERIT
			if t != nil && t.NoInherit {
				return nil, p.duplicateClauseError("NO INHERIT")
			}
			get().NoInherit = true

		case p.isType(models.TokenTypeNot) && p.peekValueIs(1, "ENFORCED") &&
			(isCheck && p.dialectAllows(dialect.MySQL) || p.IsBigQuery() && (kind == "PRIMARY KEY" || kind == "FOREIGN KEY")):
			p.advance() // Consume NOT
			p.advance() // Consume ENFORCED
			addState("NOT ENFORCED")

		case isCheck && p.isUnquotedWord("ENFORCED") && p.dialectAllows(dialect.MySQL):
			p.advance()
			addState("ENFORCED")

		case p.dialectAllows(dialect.Oracle) && p.oracleStateWord() != "":
			w := p.oracleStateWord()
			p.advance()
			addState(w)

		case (isKey || kind == "EXCLUDE") && p.isUnquotedWord("USING") && p.peekValueIs(1, "INDEX") &&
			p.dialectAllows(dialect.PostgreSQL, dialect.Oracle):
			u, err := p.parseUsingIndex()
			if err != nil {
				return nil, err
			}
			get().UsingIndex = u

		case (isKey || kind == "EXCLUDE") && p.isUnquotedWord("INCLUDE") &&
			p.peekAt(1).Token.Type == models.TokenTypeLParen && p.dialectAllows(dialect.PostgreSQL):
			p.advance() // Consume INCLUDE
			cols, quotes, err := p.parseConstraintColumnListQuoted()
			if err != nil {
				return nil, err
			}
			tl := get()
			tl.Include, tl.IncludeQuotes = cols, quotes

		case (isKey || kind == "EXCLUDE") && (p.isType(models.TokenTypeWith) || p.isUnquotedWord("WITH")) &&
			p.peekAt(1).Token.Type == models.TokenTypeLParen && p.dialectAllows(dialect.PostgreSQL, dialect.SQLServer):
			p.advance() // Consume WITH
			args, err := p.parseTypeArgsString()
			if err != nil {
				return nil, err
			}
			get().With = args

		case tc != nil && isIndexKind(kind) && p.dialectAllows(dialect.MySQL, dialect.MariaDB) && p.isIndexOptionStart():
			if err := p.parseIndexOption(get(), tc); err != nil {
				return nil, err
			}

		case (isKey || kind == "NOT NULL") && p.isType(models.TokenTypeOn) && p.peekValueIs(1, "CONFLICT") &&
			p.dialectAllows(dialect.SQLite):
			p.advance() // Consume ON
			p.advance() // Consume CONFLICT
			action := strings.ToUpper(p.currentToken.Token.Value)
			switch action {
			case "ROLLBACK", "ABORT", "FAIL", "IGNORE", "REPLACE":
			default:
				return nil, p.expectedError("ROLLBACK, ABORT, FAIL, IGNORE or REPLACE after ON CONFLICT")
			}
			p.advance()
			get().OnConflict = action

		case isKey && p.isType(models.TokenTypeOn) &&
			!p.peekValueIs(1, "CONFLICT") && p.dialectAllows(dialect.SQLServer):
			// SQL Server: ON filegroup | ON partition_scheme (column)
			p.advance() // Consume ON
			if !p.isIdentifier() && !p.isWordToken() {
				return nil, p.expectedError("filegroup after ON")
			}
			tl := get()
			tl.Filegroup = p.currentToken.Token.Value
			tl.FilegroupQuote = p.currentNameQuote()
			p.advance()
			if p.isType(models.TokenTypeLParen) {
				args, err := p.parseTypeArgsString()
				if err != nil {
					return nil, err
				}
				tl.FilegroupArgs = args
			}

		case tc != nil && kind == "EXCLUDE" && p.isType(models.TokenTypeWhere):
			p.advance() // Consume WHERE
			if !p.isType(models.TokenTypeLParen) {
				return nil, p.expectedError("( after WHERE")
			}
			p.advance() // Consume (
			e, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			if !p.isType(models.TokenTypeRParen) {
				return nil, p.expectedError(") after WHERE predicate")
			}
			p.advance() // Consume )
			tc.Exclude.Where = e

		default:
			return t, nil
		}
	}
}

// oracleStateWord returns the upper-case constraint state word at the
// current token (ENABLE, DISABLE, VALIDATE, NOVALIDATE, RELY, NORELY) or "".
func (p *Parser) oracleStateWord() string {
	if p.isQuotedIdentifierToken() {
		return ""
	}
	for _, w := range [...]string{"ENABLE", "DISABLE", "VALIDATE", "NOVALIDATE", "RELY", "NORELY"} {
		if p.isUnquotedWord(w) {
			return w
		}
	}
	return ""
}

// isIndexOptionStart reports whether the current token starts a MySQL index
// option: COMMENT 'x', VISIBLE, INVISIBLE, WITH PARSER p, KEY_BLOCK_SIZE [=]
// n, ENGINE_ATTRIBUTE / SECONDARY_ENGINE_ATTRIBUTE [=] 'x' or USING method.
func (p *Parser) isIndexOptionStart() bool {
	switch {
	case p.isUnquotedWord("COMMENT"), p.isUnquotedWord("KEY_BLOCK_SIZE"),
		p.isUnquotedWord("ENGINE_ATTRIBUTE"), p.isUnquotedWord("SECONDARY_ENGINE_ATTRIBUTE"):
		return true
	case p.isUnquotedWord("VISIBLE"), p.isUnquotedWord("INVISIBLE"):
		return true
	case p.isUnquotedWord("WITH") || p.isType(models.TokenTypeWith):
		return p.peekValueIs(1, "PARSER")
	case p.isUnquotedWord("USING"):
		for _, m := range [...]string{"BTREE", "HASH", "RTREE"} {
			if p.peekValueIs(1, m) {
				return true
			}
		}
	}
	return false
}

// parseIndexOption parses one MySQL index option (see isIndexOptionStart)
// into t, or the index method into tc.Using.
func (p *Parser) parseIndexOption(t *ast.ConstraintTail, tc *ast.TableConstraint) error {
	name := strings.ToUpper(p.currentToken.Token.Value)
	group := name
	switch name {
	case "VISIBLE", "INVISIBLE":
		group = "VISIBILITY"
	case "WITH":
		group = "WITH PARSER"
	}
	if group != "USING" && t.HasIndexOption(group) {
		return p.duplicateClauseError(group)
	}
	switch name {
	case "USING":
		prev := tc.Using
		p.parseIndexMethod(tc)
		if prev != "" && prev != tc.Using {
			return p.duplicateClauseError("USING")
		}
		return nil
	case "VISIBLE", "INVISIBLE":
		p.advance()
		t.Options = append(t.Options, ast.ConstraintIndexOption{Name: name})
	case "WITH":
		p.advance() // Consume WITH
		p.advance() // Consume PARSER
		if !p.isWordToken() {
			return p.expectedError("parser name after WITH PARSER")
		}
		t.Options = append(t.Options, ast.ConstraintIndexOption{Name: "WITH PARSER", Value: p.currentToken.Token.Value})
		p.advance()
	case "KEY_BLOCK_SIZE":
		p.advance()
		if p.isType(models.TokenTypeEq) {
			p.advance()
		}
		if !p.isType(models.TokenTypeNumber) {
			return p.expectedError("number after KEY_BLOCK_SIZE")
		}
		t.Options = append(t.Options, ast.ConstraintIndexOption{Name: name, Value: p.currentToken.Token.Value})
		p.advance()
	default: // COMMENT, ENGINE_ATTRIBUTE, SECONDARY_ENGINE_ATTRIBUTE
		p.advance()
		if name != "COMMENT" && p.isType(models.TokenTypeEq) {
			p.advance()
		}
		if !p.isStringLiteral() {
			return p.expectedError("string after " + name)
		}
		t.Options = append(t.Options, ast.ConstraintIndexOption{Name: name, Expr: p.newStringLiteral(p.currentToken.Token.Value)})
		p.advance()
	}
	return nil
}

// isIndexKind reports whether a table constraint kind is a key or index
// element, the only ones that take MySQL index options (CHECK and FOREIGN
// KEY do not).
func isIndexKind(kind string) bool {
	switch kind {
	case "PRIMARY KEY", "UNIQUE", "KEY", "INDEX", "FULLTEXT", "SPATIAL":
		return true
	}
	return false
}

// duplicateClauseError reports a constraint clause written twice, which no
// engine accepts and which would otherwise be silently collapsed.
func (p *Parser) duplicateClauseError(clause string) error {
	return goerrors.InvalidSyntaxError("duplicate "+clause+" clause in constraint", p.currentLocation(), "")
}
