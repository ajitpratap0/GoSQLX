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

// Package parser - ddl_columns.go
// Column definition and constraint parsing for CREATE TABLE statements.

package parser

import (
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// parseColumnName parses a column name in DDL context, accepting reserved keywords
// like KEY, TABLE, INDEX as column names when context is unambiguous.
// In SQLite and other dialects, many reserved words may appear as column names.
func (p *Parser) parseColumnName() *ast.Identifier {
	val := p.currentToken.Token.Value
	if val == "" {
		return nil
	}
	// Accept identifiers, double-quoted identifiers, and any keyword token
	// that could be used as a column name (e.g. KEY, TABLE, INDEX, etc.)
	switch p.currentToken.Token.Type {
	case models.TokenTypeEOF, models.TokenTypeComma, models.TokenTypeLParen,
		models.TokenTypeRParen, models.TokenTypeSemicolon, models.TokenTypePeriod,
		models.TokenTypeUnknown:
		return nil
	}
	pos := p.currentLocation()
	// A reserved word accepted bare stays bare (ast.NameQuote BareHash):
	// delimiting it would make it case-sensitive.
	ident := &ast.Identifier{Name: val, Pos: pos, Quotes: p.aliasNameQuote()}
	p.advance()
	return ident
}

// parseColumnDef parses a column definition including column constraints
func (p *Parser) parseColumnDef() (*ast.ColumnDef, error) {
	colDef := &ast.ColumnDef{}
	if err := p.parseColumnDefInto(colDef); err != nil {
		return nil, err
	}
	return colDef, nil
}

// parseColumnDefInto is parseColumnDef writing into colDef, a zero value the
// caller owns, so CREATE TABLE can parse straight into its column list
// without a heap object per column.
func (p *Parser) parseColumnDefInto(colDef *ast.ColumnDef) error {
	return p.parseColumnOrAttribute(colDef, false)
}

// In an Oracle object table the type already defines its attributes.
// The optional list following OF type supplies constraints on those names.
func (p *Parser) parseColumnOrAttribute(colDef *ast.ColumnDef, attribute bool) error {
	name := p.parseColumnName()
	if name == nil {
		return goerrors.ExpectedTokenError(
			"column name",
			p.currentToken.Token.Type.String(),
			p.currentLocation(),
			"",
		)
	}

	// Parse the data type: a (possibly multi-word) type name with optional
	// arguments and array suffixes; see parseColumnType. SQLite, ClickHouse and
	// SQL Server columns may omit it.
	dataTypeStr := ""
	if !attribute && !p.columnTypeOmitted() && !p.isDuckDBUntypedColumn() {
		var err error
		if p.dialectTyped == dialect.BigQuery && p.peekTypeAt(1) == models.TokenTypeLt && p.bigQueryAnnotatedColumnTypeAhead() {
			err = p.parseBigQueryAnnotatedColumnType(colDef)
		} else {
			dataTypeStr, err = p.parseColumnType()
		}
		if err != nil {
			return err
		}
	}

	colDef.Name, colDef.Type, colDef.NameQuote = name.Name, dataTypeStr, name.Quotes
	if dataTypeStr != "" && p.formFlags&freeFormType != 0 {
		colDef.FreeFormType = true
	}

	// ClickHouse column options that may appear between the type and the
	// standard constraint list: CODEC(...), DEFAULT expr, MATERIALIZED expr,
	// ALIAS expr, EPHEMERAL expr, TTL expr. Consume permissively; they are
	// appended to the type string for now so formatters can round-trip, and
	// not yet modeled on the AST.
	if p.dialect == string(keywords.DialectClickHouse) && dataTypeStr != "" {
		for {
			upper := strings.ToUpper(p.currentToken.Token.Value)
			if upper == "CODEC" && p.peekToken().Token.Type == models.TokenTypeLParen {
				p.advance() // CODEC
				args, err := p.parseTypeArgsString()
				if err != nil {
					return err
				}
				colDef.Type += " CODEC" + args
				continue
			}
			break
		}
	}

	// Parse column constraints. Each is parsed into a local value and
	// copied into the list, so the probe that ends the loop (and every
	// constraint) costs no heap object of its own.
	var generated, hasDefault bool
	for {
		pos := p.currentLocation()
		var constraint ast.ColumnConstraint
		ok, err := p.parseColumnConstraint(&constraint)
		if !ok && err == nil && p.dialectTyped.IsMySQLFamily() {
			ok, err = p.mysqlMariaDBColumnAttribute(&constraint, dataTypeStr)
		}
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		// A column has at most one value source: an identity, a generation
		// expression or a DEFAULT (SQL standard; PostgreSQL rejects
		// "both default and identity specified" and similar).
		switch isGen, isDefault := isGeneratedColumnConstraint(constraint.Type), constraint.Type == "DEFAULT"; {
		case isGen && generated:
			return goerrors.InvalidSyntaxError("multiple identity or generation clauses for column "+colDef.Name, pos, "")
		case (isGen && hasDefault) || (isDefault && generated):
			return goerrors.InvalidSyntaxError("both DEFAULT and an identity or generation clause for column "+colDef.Name, pos, "")
		default:
			generated = generated || isGen
			hasDefault = hasDefault || isDefault
		}
		if dataTypeStr == "" && p.dialectTyped == dialect.Oracle && (constraint.Type == "AS" || isGeneratedColumnConstraint(constraint.Type)) &&
			constraint.Keyword != "" && constraint.Keyword != "VIRTUAL" {
			// An Oracle column without a type is a virtual column: name AS
			// (expr) [VIRTUAL], never STORED or PERSISTED.
			return goerrors.InvalidSyntaxError("Oracle virtual column cannot be "+constraint.Keyword, pos, "")
		}
		colDef.Constraints = append(colDef.Constraints, constraint)
	}

	return nil
}

// isGeneratedColumnConstraint reports whether a column constraint type is a
// GENERATED ... AS IDENTITY or GENERATED ALWAYS AS (expression) clause.
func isGeneratedColumnConstraint(typ string) bool {
	switch typ {
	case "GENERATED ALWAYS AS IDENTITY", "GENERATED BY DEFAULT AS IDENTITY",
		"GENERATED BY DEFAULT ON NULL AS IDENTITY", "GENERATED ALWAYS AS":
		return true
	}
	return false
}

// parseColumnConstraint parses a single column constraint, optionally named
// with CONSTRAINT <name>, into c (a zero value the caller owns). It reports
// whether a constraint was found.
func (p *Parser) parseColumnConstraint(c *ast.ColumnConstraint) (bool, error) {
	if !p.isType(models.TokenTypeConstraint) {
		return p.parseColumnConstraintBody(c)
	}
	p.advance() // Consume CONSTRAINT
	name := ""
	if p.isIdentifier() || (p.isWordToken() && !p.atColumnConstraintStart()) {
		name = p.currentToken.Token.Value
		p.advance()
	}
	ok, err := p.parseColumnConstraintBody(c)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, p.expectedError("constraint after CONSTRAINT name")
	}
	c.Name = name
	return true, nil
}

// parseColumnConstraintBody parses the constraint itself, without a leading
// CONSTRAINT <name>.
func (p *Parser) parseColumnConstraintBody(c *ast.ColumnConstraint) (bool, error) {
	ok, err := p.parseColumnConstraintKind(c)
	if err != nil || !ok {
		return ok, err
	}
	switch c.Type {
	case "NULL":
		if p.dialectTyped == dialect.Oracle {
			c.Tail, err = p.parseConstraintTail(c.Tail, nil, c.Type, nil)
		}
	case "PRIMARY KEY", "NOT NULL", "UNIQUE", "CHECK", "REFERENCES":
		if p.dialectTyped == dialect.SQLServer && c.Keyword == "NONCLUSTERED" && p.isUnquotedWord("HASH") {
			p.parseSQLServerHashColumnKey(c)
		}
		c.Tail, err = p.parseConstraintTail(c.Tail, nil, c.Type, nil)
		if err != nil {
			return false, err
		}
	}
	return err == nil, err
}

// parseColumnConstraintKind parses the constraint itself into constraint,
// without its characteristics (see parseConstraintTail).
func (p *Parser) parseColumnConstraintKind(constraint *ast.ColumnConstraint) (bool, error) {
	if len(p.currentToken.Token.Value) == len("ANNOTATIONS") && p.coverageOracleAnnotationsAhead() {
		return p.parseCoverageOracleColumnAnnotations(constraint)
	}
	if p.IsSnowflake() && p.snowflakeColumnPolicyStart() {
		return true, p.snowflakeColumnPolicy(constraint)
	}
	// PRIMARY KEY
	if p.isType(models.TokenTypePrimary) {
		p.advance() // Consume PRIMARY
		if !p.isType(models.TokenTypeKey) {
			return false, p.expectedError("KEY after PRIMARY")
		}
		p.advance() // Consume KEY
		constraint.Type = "PRIMARY KEY"
		constraint.Keyword = p.parseClusterKeyword()
		if p.isAnyType(models.TokenTypeAsc, models.TokenTypeDesc) && p.dialectAllows(dialect.SQLite) {
			// SQLite: PRIMARY KEY ASC | DESC
			constraint.Tail = &ast.ConstraintTail{Order: strings.ToUpper(p.currentToken.Token.Value)}
			p.advance()
		}
		return true, nil
	}

	// NOT NULL, NOT DEFERRABLE, NOT FOR REPLICATION
	if p.isType(models.TokenTypeNot) {
		p.advance() // Consume NOT
		switch {
		case p.isType(models.TokenTypeNull):
			p.advance() // Consume NULL
			constraint.Type = "NOT NULL"
		case p.isUnquotedWord("DEFERRABLE") && p.dialectAllows(dialect.PostgreSQL, dialect.SQLite, dialect.Oracle, dialect.Redshift, dialect.Snowflake, dialect.Generic):
			p.advance() // Consume DEFERRABLE
			constraint.Type = "NOT DEFERRABLE"
		case p.isType(models.TokenTypeFor) && p.peekValueIs(1, "REPLICATION") && p.dialectAllows(dialect.SQLServer):
			p.advance() // Consume FOR
			p.advance() // Consume REPLICATION
			constraint.Type = "NOT FOR REPLICATION"
		default:
			return false, p.expectedError("NULL after NOT")
		}
		return true, nil
	}

	// NULL (explicit nullable)
	if p.isType(models.TokenTypeNull) {
		p.advance() // Consume NULL
		constraint.Type = "NULL"
		return true, nil
	}

	// UNIQUE
	if p.isType(models.TokenTypeUnique) {
		p.advance() // Consume UNIQUE
		constraint.Type = "UNIQUE"
		if p.isType(models.TokenTypeKey) && p.dialectTyped.IsMySQLFamily() {
			p.advance()
			constraint.Keyword = "KEY"
			return true, nil
		}
		if kw := p.postgresNullTreatment(); kw != "" {
			constraint.Keyword = kw
			return true, nil
		}
		constraint.Keyword = p.parseClusterKeyword()
		return true, nil
	}

	// DEFAULT value
	if p.isType(models.TokenTypeDefault) {
		p.advance() // Consume DEFAULT
		constraint.Type = "DEFAULT"
		if p.isType(models.TokenTypeOn) && p.peekToken().Token.Type == models.TokenTypeNull && p.dialectAllows(dialect.Oracle, dialect.Generic) {
			// Oracle: DEFAULT ON NULL [FOR INSERT ONLY | FOR INSERT AND
			// UPDATE] expr (the FOR clause is Oracle 23ai).
			p.advance() // Consume ON
			p.advance() // Consume NULL
			constraint.Keyword = "ON NULL"
			if p.isType(models.TokenTypeFor) && p.peekToken().Token.Type == models.TokenTypeInsert {
				switch {
				case p.peekValueIs(2, "ONLY"):
					constraint.Keyword = "ON NULL FOR INSERT ONLY"
				case p.peekValueIs(2, "AND") && p.peekValueIs(3, "UPDATE"):
					constraint.Keyword = "ON NULL FOR INSERT AND UPDATE"
					p.advance() // Consume AND
				default:
					return false, p.expectedError("ONLY or AND UPDATE after DEFAULT ON NULL FOR INSERT")
				}
				p.advance() // Consume FOR
				p.advance() // Consume INSERT
				p.advance() // Consume ONLY / UPDATE
			}
		}

		expr, err := p.parseColumnDefault()
		if err != nil {
			return false, err
		}
		constraint.Default = expr
		return true, nil
	}

	// CHECK (expression)
	if p.isType(models.TokenTypeCheck) {
		p.advance() // Consume CHECK
		constraint.Type = "CHECK"

		if !p.isType(models.TokenTypeLParen) {
			return false, p.expectedError("( after CHECK")
		}
		p.advance() // Consume (

		expr, err := p.parseExpression()
		if err != nil {
			return false, err
		}
		constraint.Check = expr

		if !p.isType(models.TokenTypeRParen) {
			return false, p.expectedError(") after CHECK expression")
		}
		p.advance() // Consume )
		return true, nil
	}

	if p.isType(models.TokenTypeForeign) && p.dialectTyped.SupportsInlineForeignKey() {
		if err := p.parseCoverageInlineForeignKey(constraint); err != nil {
			return false, err
		}
	}
	// REFERENCES table(column) - inline foreign key
	if p.isType(models.TokenTypeReferences) {
		p.advance() // Consume REFERENCES
		constraint.Type = "REFERENCES"

		// Parse referenced table name (supports quoted and schema-qualified names)
		if !p.isIdentifier() {
			return false, p.expectedError("table name after REFERENCES")
		}
		from, noted := p.currentPos, p.hasLostDelimiter
		refTable, refTableQuote, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return false, err
		}
		refDef := &ast.ReferenceDefinition{Table: refTable, TableQuote: refTableQuote}
		if p.hasLostDelimiter != noted {
			refDef.SetTableDots(p.recoverNameDots(from))
		}

		// Parse optional column list
		if p.isType(models.TokenTypeLParen) {
			p.advance() // Consume (
			for {
				if !p.isIdentifier() {
					return false, p.expectedError("column name in REFERENCES")
				}
				refDef.ColumnQuotes = nameQuoteList(refDef.ColumnQuotes, len(refDef.Columns), p.currentNameQuote())
				refDef.Columns = append(refDef.Columns, p.currentToken.Token.Value)
				p.advance()

				if p.isType(models.TokenTypeComma) {
					p.advance()
					continue
				}
				break
			}
			if !p.isType(models.TokenTypeRParen) {
				return false, p.expectedError(") after REFERENCES columns")
			}
			p.advance() // Consume )
		}

		// Parse optional MATCH and ON DELETE/UPDATE
		if err := p.parseReferenceTail(refDef); err != nil {
			return false, err
		}
		constraint.References = refDef
		return true, nil
	}

	// AUTO_INCREMENT (MySQL)
	if p.isType(models.TokenTypeAutoIncrement) {
		// Keep the spelling: SQLite and Snowflake write AUTOINCREMENT, which
		// is not valid in MySQL, and MySQL AUTO_INCREMENT is not valid there.
		if equalsUpper(p.currentToken.Token.Value, "AUTOINCREMENT") {
			constraint.Keyword = "AUTOINCREMENT"
		}
		p.advance() // Consume AUTO_INCREMENT / AUTOINCREMENT
		constraint.Type = "AUTO_INCREMENT"
		constraint.AutoIncrement = true
		if p.IsSnowflake() {
			return true, p.parseCoverageIdentityOptions(constraint)
		}
		return true, nil
	}

	// Dialect constraints (GENERATED, COMMENT, COLLATE, ON UPDATE, IDENTITY,
	// DEFERRABLE, ClickHouse column clauses, ...); see ddl_column_ext.go.
	if p.dialectTyped == dialect.SQLServer {
		if ok, err := p.parseSQLServerColumnConstraint(constraint); ok || err != nil {
			return ok, err
		}
	}
	return p.parseColumnConstraintExt(constraint)
}

// parseReferenceTail parses the MATCH {FULL | PARTIAL | SIMPLE | name} type
// and the ON DELETE / ON UPDATE actions of a REFERENCES clause into r, in
// any order (PostgreSQL writes MATCH first, SQLite accepts it anywhere).
func (p *Parser) parseReferenceTail(r *ast.ReferenceDefinition) error {
	for {
		switch {
		case p.isType(models.TokenTypeOn) && p.peekToken().Token.Type == models.TokenTypeDelete:
			p.advance() // Consume ON
			p.advance() // Consume DELETE
			if r.OnDelete = p.parseReferentialAction(); r.OnDelete == "" {
				return p.expectedError(referentialActions)
			}
			if p.IsPostgreSQL() && (r.OnDelete == "SET NULL" || r.OnDelete == "SET DEFAULT") && p.isType(models.TokenTypeLParen) {
				var err error
				r.DeleteColumns, r.DeleteColumnQuotes, err = p.parseConstraintColumnListQuoted()
				if err != nil {
					return err
				}
			}
		case p.isType(models.TokenTypeOn) && p.peekToken().Token.Type == models.TokenTypeUpdate:
			p.advance() // Consume ON
			p.advance() // Consume UPDATE
			r.UpdateFirst = r.OnDelete == ""
			if r.OnUpdate = p.parseReferentialAction(); r.OnUpdate == "" {
				return p.expectedError(referentialActions)
			}
		case p.isUnquotedWord("MATCH") && p.peekAt(1).Token.Quote == 0 && isBareWordValue(p.peekAt(1).Token.Value) &&
			p.alterDialect(dialectPostgres, dialectMySQLFamily, dialectSQLite, dialectSnowflake):
			// MATCH FULL | PARTIAL | SIMPLE: Oracle, SQL Server, Redshift,
			// BigQuery and ClickHouse have no MATCH clause.
			if r.Match != "" {
				return p.duplicateClauseError("MATCH")
			}
			p.advance() // Consume MATCH
			r.Match = strings.ToUpper(p.currentToken.Token.Value)
			p.advance()
		default:
			return nil
		}
	}
}

const referentialActions = "CASCADE, RESTRICT, SET NULL, SET DEFAULT or NO ACTION"

// parseReferentialAction parses a single referential action (CASCADE, SET NULL, etc.)
func (p *Parser) parseReferentialAction() string {
	if p.isType(models.TokenTypeCascade) {
		p.advance()
		return "CASCADE"
	}
	if p.isType(models.TokenTypeRestrict) {
		p.advance()
		return "RESTRICT"
	}
	if p.isType(models.TokenTypeSet) {
		p.advance() // Consume SET
		if p.isType(models.TokenTypeNull) {
			p.advance()
			return "SET NULL"
		}
		if p.isType(models.TokenTypeDefault) {
			p.advance()
			return "SET DEFAULT"
		}
	}
	if p.isTokenMatch("NO") {
		p.advance() // Consume NO
		if p.isTokenMatch("ACTION") {
			p.advance()
			return "NO ACTION"
		}
	}
	return ""
}

// parseConstraintColumnListQuoted parses a parenthesized list of column
// names and also returns how each was delimited (nil when none keeps its
// delimiters; see ast.NameQuote).
func (p *Parser) parseConstraintColumnListQuoted() ([]string, []ast.NameQuote, error) {
	if !p.isType(models.TokenTypeLParen) {
		return nil, nil, p.expectedError("( for column list")
	}
	p.advance() // Consume (

	var columns []string
	var quotes []ast.NameQuote
	for {
		if !p.isIdentifier() {
			return nil, nil, p.expectedError("column name")
		}
		quotes = nameQuoteList(quotes, len(columns), p.currentNameQuote())
		columns = append(columns, p.currentToken.Token.Value)
		p.advance()

		if p.isType(models.TokenTypeComma) {
			p.advance()
			continue
		}
		break
	}

	if !p.isType(models.TokenTypeRParen) {
		return nil, nil, p.expectedError(") after column list")
	}
	p.advance() // Consume )

	return columns, quotes, nil
}

// parseTypeArgsString consumes a balanced parenthesised type-argument list
// and returns it as a string (including the outer parens). Supports nested
// types like Array(Nullable(String)), Map(String, Array(UInt32)),
// Tuple(a UInt8, b String), DateTime64(3, 'UTC'), and engine arguments like
// ReplicatedMergeTree('/path', '{replica}'). The current token must be '('.
func (p *Parser) parseTypeArgsString() (string, error) {
	if !p.isType(models.TokenTypeLParen) {
		return "", p.expectedError("(")
	}

	var buf strings.Builder
	depth := 0
	prevWasIdent := false // for inserting spaces between adjacent tokens (e.g. "a UInt8")

	for {
		tok := p.currentToken.Token
		switch tok.Type {
		case models.TokenTypeEOF:
			return "", p.expectedError(") to close type arguments")
		case models.TokenTypeLParen:
			buf.WriteByte('(')
			depth++
			prevWasIdent = false
			p.advance()
			continue
		case models.TokenTypeRParen:
			buf.WriteByte(')')
			depth--
			p.advance()
			if depth == 0 {
				return buf.String(), nil
			}
			// A word after ")" is separated from it: "sum(b) GROUP BY a".
			prevWasIdent = true
			continue
		case models.TokenTypeComma:
			buf.WriteString(", ")
			prevWasIdent = false
			p.advance()
			continue
		case models.TokenTypeMinus, models.TokenTypePlus:
			// A sign before a number stays attached to it: INCREMENT BY -1.
			if p.peekToken().Token.Type == models.TokenTypeNumber {
				if prevWasIdent {
					buf.WriteByte(' ')
				}
				buf.WriteString(tok.Value)
				prevWasIdent = false
				p.advance()
				continue
			}
		}

		if err := p.writeRawLeaf(&buf, tok, prevWasIdent); err != nil {
			return "", err
		}
		prevWasIdent = true

		p.advance()
	}
}

// writeRawLeaf writes one token of a verbatim text capture: string literals
// and delimited names keep their delimiters, everything else is written by
// its value. Two adjacent words are separated by a space (afterWord).
func (p *Parser) writeRawLeaf(buf *strings.Builder, tok models.Token, afterWord bool) error {
	// Render leaf token. Quote string literals; everything else is rendered
	// by its raw value (numbers, identifiers, keywords like Nullable / Array).
	val := tok.Value
	if val == "" && !isQuotedTokenType(tok) {
		return p.expectedError("type argument")
	}

	// Insert a space when two adjacent leaf tokens both look like identifiers
	// or numbers — this preserves "name Type" pairs in named tuple elements.
	if afterWord && !p.rawLiteralAdjacentToCharset(tok) {
		buf.WriteByte(' ')
	}

	switch {
	case (tok.Quote == 'q' || tok.Quote == 'n') && tok.Type == models.TokenTypeSingleQuotedString:
		// A normal doubled-quote literal has the same value and also passes
		// the raw clause's conservative safety validation.
		writeDelimitedToken(buf, val, '\'')
		return nil
	case isQuotedTokenType(tok):
		p.writeTokenSource(buf, p.currentToken)
	default:
		buf.WriteString(val)
	}
	return nil
}

// A MySQL charset introducer forms one lexical unit with the following
// string when the two tokens touched in the source (_utf8mb4'text').
func (p *Parser) rawLiteralAdjacentToCharset(tok models.Token) bool {
	if p.currentPos == 0 || !p.dialectAllows(dialect.MySQL, dialect.MariaDB) || !isQuotedTokenType(tok) {
		return false
	}
	prev := p.tokens[p.currentPos-1]
	return prev.End.Line != 0 && prev.End == p.currentToken.Start &&
		prev.Token.Type == models.TokenTypeIdentifier && prev.Token.Quote == 0 &&
		strings.HasPrefix(prev.Token.Value, "_")
}

// writeDelimitedToken writes val delimited with quote (' " ` or [), doubling
// any closing delimiter inside it so the text reads back as one token.
func writeDelimitedToken(buf *strings.Builder, val string, quote rune) {
	closer := quote
	if quote == '[' {
		closer = ']'
	}
	buf.WriteRune(quote)
	buf.WriteString(strings.ReplaceAll(val, string(closer), string(closer)+string(closer)))
	buf.WriteRune(closer)
}

// isQuotedTokenType reports whether tok is a string literal or a delimited
// identifier, whose empty value is still a token.
func isQuotedTokenType(tok models.Token) bool {
	switch tok.Type {
	case models.TokenTypeString, models.TokenTypeSingleQuotedString, models.TokenTypeDoubleQuotedString,
		models.TokenTypeNationalStringLiteral, models.TokenTypeEscapedStringLiteral,
		models.TokenTypeUnicodeStringLiteral, models.TokenTypeHexStringLiteral,
		models.TokenTypeByteStringLiteral, models.TokenTypeDollarQuotedString,
		models.TokenTypeTripleSingleQuotedString, models.TokenTypeTripleDoubleQuotedString:
		return true
	}
	return tok.Quote != 0
}

// isClauseArgument reports whether the current tokens start the clause words
// that follow the first argument of a JSON_TABLE (COLUMNS ( ...) or XMLTABLE
// (PASSING ... or COLUMNS ...) call named funcName.
func (p *Parser) isClauseArgument(funcName string) bool {
	switch {
	case equalsUpper(funcName, "JSON_TABLE"):
		return p.isJSONTableClause()
	case equalsUpper(funcName, "XMLTABLE"):
		return (p.isUnquotedWord("PASSING") || p.isUnquotedWord("COLUMNS")) &&
			p.dialectAllows(dialect.Oracle, dialect.PostgreSQL)
	}
	return false
}

// parseClauseArgument reads JSON_TABLE columns or the XMLTABLE clause.
func (p *Parser) parseClauseArgument(funcName string, head ast.Expression, argc int) (*ast.ClauseArgument, error) {
	table := equalsUpper(funcName, "JSON_TABLE")
	// Stored legacy fingerprints hold the column list as it was written.
	raw := table && p.legacyShapes && p.isUnquotedWord("COLUMNS") && p.peekTypeAt(1) == models.TokenTypeLParen
	if table && !raw {
		return p.jsonTableArgument(head, argc)
	}
	pos := p.currentLocation()
	var clause string
	var err error
	if raw {
		p.advance() // COLUMNS
		clause, err = p.parseTypeArgsString()
		clause = "COLUMNS " + clause
	} else {
		clause, err = p.parseRawUntilClose()
	}
	if err != nil {
		return nil, err
	}
	if !ast.IsPlainRawText(clause) {
		return nil, goerrors.UnsupportedFeatureError(
			funcName+" clause with backslashes or unusual characters",
			pos,
			"",
		)
	}
	return &ast.ClauseArgument{Head: head, Clause: clause, Pos: pos}, nil
}

// parseRawUntilClose consumes tokens up to, but not including, the ")" that
// closes the enclosing call and returns them as text, as parseTypeArgsString
// does for a parenthesized list.
func (p *Parser) parseRawUntilClose() (string, error) {
	var buf strings.Builder
	depth := 0
	prevWasWord := false
	for {
		tok := p.currentToken.Token
		switch tok.Type {
		case models.TokenTypeEOF:
			return "", p.expectedError(") to close the call")
		case models.TokenTypeLParen:
			buf.WriteByte('(')
			depth++
			prevWasWord = false
			p.advance()
			continue
		case models.TokenTypeRParen:
			if depth == 0 {
				return buf.String(), nil
			}
			buf.WriteByte(')')
			depth--
			prevWasWord = true
			p.advance()
			continue
		case models.TokenTypeComma:
			buf.WriteString(", ")
			prevWasWord = false
			p.advance()
			continue
		}
		if err := p.writeRawLeaf(&buf, tok, prevWasWord); err != nil {
			return "", err
		}
		prevWasWord = true
		p.advance()
	}
}

// isBareWordValue reports whether s is one bare word: a letter or '_'
// followed by letters, digits and '_'.
func isBareWordValue(s string) bool {
	if s == "" || (s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '_' && (c|0x20 < 'a' || c|0x20 > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}
