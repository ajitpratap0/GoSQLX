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

// Package parser - ddl_column_ext.go
// Column data types and the dialect column attributes of CREATE TABLE /
// ALTER TABLE ... ADD COLUMN: multi-word and array types, typeless columns,
// MySQL / T-SQL / Oracle / PostgreSQL / Snowflake / ClickHouse column
// constraints, identity and generated columns.

package parser

import (
	"slices"
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// dialectAllows reports whether syntax that belongs to the listed dialects
// may be parsed: the active dialect is one of them, or no dialect is set (the
// permissive default).
func (p *Parser) dialectAllows(ds ...dialect.Dialect) bool {
	if p.dialectTyped == dialect.Unknown {
		return true
	}
	return slices.Contains(ds, p.dialectTyped)
}

// atColumnConstraintStart reports whether the current token begins a column
// constraint that is recognised without looking at the dialect. It decides
// whether a SQLite column has no type and whether CONSTRAINT <name> is
// followed by a name or by the constraint itself.
func (p *Parser) atColumnConstraintStart() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypePrimary, models.TokenTypeNot, models.TokenTypeNull,
		models.TokenTypeUnique, models.TokenTypeCheck, models.TokenTypeDefault,
		models.TokenTypeReferences, models.TokenTypeConstraint, models.TokenTypeCollate,
		models.TokenTypeAs, models.TokenTypeAutoIncrement:
		return true
	}
	return p.isUnquotedWord("GENERATED")
}

// columnTypeOmitted reports whether the column has no data type: a SQLite
// column may be just a name, a ClickHouse column may start with its DEFAULT /
// MATERIALIZED / ALIAS / EPHEMERAL / CODEC clause, and a SQL Server computed
// column is "name AS expression".
func (p *Parser) columnTypeOmitted() bool {
	switch p.dialectTyped {
	case dialect.SQLite:
		return p.isAnyType(models.TokenTypeComma, models.TokenTypeRParen) || p.atColumnConstraintStart()
	case dialect.ClickHouse:
		return p.isType(models.TokenTypeDefault) ||
			p.isUnquotedWord("MATERIALIZED") || p.isUnquotedWord("ALIAS") ||
			p.isUnquotedWord("EPHEMERAL") ||
			(p.isUnquotedWord("CODEC") && p.peekToken().Token.Type == models.TokenTypeLParen)
	case dialect.SQLServer:
		return p.isType(models.TokenTypeAs)
	case dialect.Oracle, dialect.Generic, dialect.DuckDB:
		// Oracle and DuckDB virtual column without a data type: name AS (expr) or
		// name GENERATED ALWAYS AS (expr).
		return p.isType(models.TokenTypeAs) && p.peekToken().Token.Type == models.TokenTypeLParen ||
			p.isUnquotedWord("GENERATED") && p.peekValueIs(1, "ALWAYS") &&
				p.peekTypeAt(2) == models.TokenTypeAs && p.peekTypeAt(3) == models.TokenTypeLParen
	}
	return false
}

// intervalFieldAt reports whether the token at offset is an interval field.
func (p *Parser) intervalFieldAt(offset int) bool {
	v := p.peekAt(offset).Token.Value
	for _, f := range [...]string{"YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND"} {
		if equalsUpper(v, f) {
			return true
		}
	}
	return false
}

// timeZoneClauseLen returns the number of tokens of a WITH / WITHOUT [LOCAL]
// TIME ZONE clause starting at the current token, or 0 when there is none.
func (p *Parser) timeZoneClauseLen() int {
	if !p.isUnquotedWord("WITH") && !p.isUnquotedWord("WITHOUT") {
		return 0
	}
	switch {
	case p.peekValueIs(1, "TIME") && p.peekValueIs(2, "ZONE"):
		return 3
	case p.peekValueIs(1, "LOCAL") && p.peekValueIs(2, "TIME") && p.peekValueIs(3, "ZONE"):
		return 4
	}
	return 0
}

// typeWordFollows reports whether the current word continues a multi-word
// type whose last word is prev (upper case; first is the type's first word).
// Only known sequences continue: DOUBLE PRECISION, CHARACTER VARYING,
// NATIONAL CHARACTER, BINARY LARGE OBJECT, INTERVAL DAY TO SECOND, SQLite's
// UNSIGNED BIG INT / VARYING CHARACTER / NATIVE CHARACTER, and MySQL's
// UNSIGNED / SIGNED / ZEROFILL after a numeric type.
func (p *Parser) typeWordFollows(prev, first string) bool {
	if !p.isWordToken() || p.isQuotedIdentifierToken() {
		return false
	}
	v := p.currentToken.Token.Value
	switch prev {
	case "ZONE":
		return false
	case "DOUBLE":
		if equalsUpper(v, "PRECISION") {
			return true
		}
	case "CHARACTER", "CHAR", "NCHAR", "BIT", "BINARY":
		if equalsUpper(v, "VARYING") {
			return true
		}
		if prev != "BIT" && prev != "NCHAR" && equalsUpper(v, "LARGE") {
			return true
		}
	case "NATIONAL":
		return equalsUpper(v, "CHARACTER") || equalsUpper(v, "CHAR") || equalsUpper(v, "VARCHAR")
	case "LARGE":
		return equalsUpper(v, "OBJECT")
	case "VARYING":
		if first == "VARYING" && equalsUpper(v, "CHARACTER") {
			return true
		}
	case "NATIVE":
		return equalsUpper(v, "CHARACTER")
	case "UNSIGNED":
		if first == "UNSIGNED" && equalsUpper(v, "BIG") {
			return true
		}
	case "BIG":
		return equalsUpper(v, "INT") || equalsUpper(v, "INTEGER")
	case "LONG":
		return equalsUpper(v, "VARCHAR") || equalsUpper(v, "VARBINARY") || equalsUpper(v, "RAW")
	case "INTERVAL":
		return p.intervalFieldAt(0)
	case "YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND":
		if first == "INTERVAL" && equalsUpper(v, "TO") && p.intervalFieldAt(1) {
			return true
		}
	case "TO":
		return first == "INTERVAL" && p.intervalFieldAt(0)
	}
	// MySQL numeric attributes follow any type, after its arguments too.
	return equalsUpper(v, "UNSIGNED") || equalsUpper(v, "SIGNED") || equalsUpper(v, "ZEROFILL")
}

// parseColumnType parses a column data type: a type name (possibly
// schema-qualified) followed by any of its arguments, the words of a
// multi-word type, a WITH / WITHOUT TIME ZONE clause, MySQL numeric
// attributes (UNSIGNED, ZEROFILL) and PostgreSQL array suffixes (text[],
// int ARRAY[3]). The text is kept as one string, as for the simple types.
//
// Parameterised and nested types such as VARCHAR(100), DECIMAL(10,2),
// Array(Nullable(String)), Map(String, Array(UInt32)), Tuple(a UInt8,
// b String), DateTime64(3, 'UTC') and ReplicatedMergeTree('/path',
// '{replica}') are collected by a depth-tracking token collector that
// round-trips the type string.
func (p *Parser) parseColumnType() (string, error) {
	p.formFlags &^= freeFormType
	if p.duckDB() {
		return p.parseDataType()
	}
	// Use parseColumnName to accept keyword-based type names such as
	// INTEGER, TEXT, REAL.
	typeName := typeNameTokenSQL(p.currentToken.Token)
	base := p.parseColumnName()
	if base == nil {
		return "", goerrors.ExpectedTokenError(
			"data type",
			p.currentToken.Token.Type.String(),
			p.currentLocation(),
			"",
		)
	}
	typ := typeName
	for p.isType(models.TokenTypePeriod) && p.peekToken().Token.Value != "" &&
		p.peekToken().Token.Type != models.TokenTypeMul {
		p.advance() // Consume .
		typ += "." + typeNameTokenSQL(p.currentToken.Token)
		p.advance()
	}
	first := strings.ToUpper(typ)
	if (first == "ARRAY" || first == "STRUCT") && p.isType(models.TokenTypeLt) && p.IsBigQuery() {
		// BigQuery ARRAY<T> and STRUCT<name T, ...> columns.
		args, err := p.parseBigQueryTypeArgs(first == "ARRAY")
		if err != nil {
			return "", err
		}
		return typ + args, nil
	}
	prev := first
	argsLast := false
	for {
		switch {
		case p.isType(models.TokenTypeLParen) && !argsLast:
			if p.formFlags&freeFormType != 0 && !p.sqliteSizeArgsFollow() {
				// SQLite's free-form type takes only (n) or (n, m); anything
				// else in parentheses is not part of a type, so the column
				// definition ends here and the caller rejects the rest.
				return typ, nil
			}
			args, err := p.parseTypeArgsString()
			if err != nil {
				return "", err
			}
			typ += args
			argsLast = true
			continue
		case p.isType(models.TokenTypeLBracket) && p.dialectAllows(dialect.PostgreSQL, dialect.Redshift):
			suffix, ok := p.parseArraySuffix()
			if !ok {
				return typ, nil
			}
			typ += suffix
			argsLast = true
			continue
		case (prev == "TIME" || prev == "TIMESTAMP") && p.timeZoneClauseLen() > 0:
			for n := p.timeZoneClauseLen(); n > 0; n-- {
				typ += " " + p.currentToken.Token.Value
				p.advance()
			}
			prev, argsLast = "ZONE", true
			continue
		case p.isUnquotedWord("ARRAY") && p.dialectAllows(dialect.PostgreSQL, dialect.Redshift) &&
			(prev != "ARRAY"):
			typ += " " + p.currentToken.Token.Value
			p.advance()
			prev, argsLast = "ARRAY", false
			continue
		case p.typeWordFollows(prev, first):
			typ += " " + p.currentToken.Token.Value
			prev = strings.ToUpper(p.currentToken.Token.Value)
			argsLast = false
			p.advance()
			continue
		case !argsLast && p.sqliteTypeWord():
			p.formFlags |= freeFormType
			typ += " " + p.currentToken.Token.Value
			prev = strings.ToUpper(p.currentToken.Token.Value)
			argsLast = false
			p.advance()
			continue
		}
		return typ, nil
	}
}

// sqliteTypeWord reports whether the current token is one more word of a
// SQLite type name. SQLite's type-affinity grammar accepts any sequence of
// identifiers as the type ("name" in a column definition), optionally
// followed by (n[, m]); this also covers names such as UNSIGNED BIG INT,
// VARYING CHARACTER and NATIVE CHARACTER that no fixed list can complete.
// Words that start a column
// constraint (GENERATED, DEFERRABLE, INITIALLY, ...) are never type words.
func (p *Parser) sqliteTypeWord() bool {
	if p.dialectTyped != dialect.SQLite || !p.isType(models.TokenTypeIdentifier) || p.isQuotedIdentifierToken() {
		return false
	}
	switch strings.ToUpper(p.currentToken.Token.Value) {
	case "GENERATED", "DEFERRABLE", "INITIALLY", "AUTOINCREMENT", "VISIBLE", "INVISIBLE",
		"SRID", "COMMENT", "CHARSET", "CODEC", "TTL", "MATERIALIZED", "ALIAS", "EPHEMERAL",
		"IDENTITY", "WITHOUT", "ENFORCED", "NOENFORCED", "STORED", "VIRTUAL", "ROWGUIDCOL",
		"FILESTREAM", "MASKED", "COLUMN_SET", "CLUSTERED", "NONCLUSTERED", "COLUMNSTORE":
		return false
	}
	return true
}

// sqliteSizeArgsFollow reports whether the tokens from the current "(" are
// SQLite's type size arguments: "(" signed-number [, signed-number] ")".
func (p *Parser) sqliteSizeArgsFollow() bool {
	i := 1
	for n := 0; n < 2; n++ {
		if t := p.peekTypeAt(i); t == models.TokenTypePlus || t == models.TokenTypeMinus {
			i++
		}
		if p.peekTypeAt(i) != models.TokenTypeNumber {
			return false
		}
		i++
		if p.peekTypeAt(i) == models.TokenTypeRParen {
			return true
		}
		if p.peekTypeAt(i) != models.TokenTypeComma {
			return false
		}
		i++
	}
	return false
}

// parseArraySuffix consumes one "[]" or "[n]" and returns it. ok is false,
// with nothing consumed, when the brackets are not an array suffix.
func (p *Parser) parseArraySuffix() (string, bool) {
	switch {
	case p.peekTypeAt(1) == models.TokenTypeRBracket:
		p.advance()
		p.advance()
		return "[]", true
	case p.peekTypeAt(1) == models.TokenTypeNumber && p.peekTypeAt(2) == models.TokenTypeRBracket:
		n := p.peekAt(1).Token.Value
		p.advance()
		p.advance()
		p.advance()
		return "[" + n + "]", true
	}
	return "", false
}

// parseClusterKeyword consumes the optional T-SQL CLUSTERED / NONCLUSTERED
// that follows PRIMARY KEY or UNIQUE and returns it upper-cased.
func (p *Parser) parseClusterKeyword() string {
	if !p.dialectAllows(dialect.SQLServer) {
		return ""
	}
	for _, kw := range [...]string{"CLUSTERED", "NONCLUSTERED"} {
		if p.isUnquotedWord(kw) {
			p.advance()
			return kw
		}
	}
	return ""
}

// parseIdentityOptions parses the options of an IDENTITY / AUTOINCREMENT
// column: "(seed, increment)" or Snowflake's "START n INCREMENT m [ORDER |
// NOORDER]". It returns the options as text, or "" when there are none.
func (p *Parser) parseIdentityOptions() (string, error) {
	var parts []string
	if p.isType(models.TokenTypeLParen) {
		args, err := p.parseTypeArgsString()
		if err != nil {
			return "", err
		}
		parts = append(parts, args)
	}
	for {
		switch {
		case p.isUnquotedWord("START") || p.isUnquotedWord("INCREMENT"):
			word := strings.ToUpper(p.currentToken.Token.Value)
			next := p.peekToken().Token
			sign := ""
			if next.Type == models.TokenTypeMinus && p.peekTypeAt(2) == models.TokenTypeNumber {
				sign = "-"
				next = p.peekAt(2).Token
			}
			if next.Type != models.TokenTypeNumber {
				return "", p.expectedError("number after " + word)
			}
			p.advance() // START / INCREMENT
			if sign != "" {
				p.advance() // -
			}
			parts = append(parts, word+" "+sign+p.currentToken.Token.Value)
			p.advance()
		case p.isUnquotedWord("ORDER") || p.isUnquotedWord("NOORDER"):
			parts = append(parts, strings.ToUpper(p.currentToken.Token.Value))
			p.advance()
		default:
			return strings.Join(parts, " "), nil
		}
	}
}

// parseEncryptOptions parses the options after an Oracle ENCRYPT column
// attribute and returns them as text ("" when there are none):
// USING 'algorithm', IDENTIFIED BY password, an 'integrity algorithm'
// string and SALT / NO SALT, in the order Oracle requires.
func (p *Parser) parseEncryptOptions() (string, error) {
	var parts []string
	if p.isUnquotedWord("USING") {
		p.advance() // Consume USING
		if !p.isStringLiteral() {
			return "", p.expectedError("encryption algorithm string after USING")
		}
		parts = append(parts, "USING "+sqlQuote(p.currentToken.Token.Value))
		p.advance()
	}
	if p.isUnquotedWord("IDENTIFIED") && p.peekValueIs(1, "BY") {
		p.advance() // Consume IDENTIFIED
		p.advance() // Consume BY
		if !p.isWordToken() || p.isQuotedIdentifierToken() {
			return "", p.expectedError("password after IDENTIFIED BY")
		}
		parts = append(parts, "IDENTIFIED BY "+p.currentToken.Token.Value)
		p.advance()
	}
	if p.isStringLiteral() {
		parts = append(parts, sqlQuote(p.currentToken.Token.Value))
		p.advance()
	}
	switch {
	case p.isUnquotedWord("SALT"):
		parts = append(parts, "SALT")
		p.advance()
	case p.isUnquotedWord("NO") && p.peekValueIs(1, "SALT"):
		parts = append(parts, "NO SALT")
		p.advance() // Consume NO
		p.advance() // Consume SALT
	}
	return strings.Join(parts, " "), nil
}

// sqlQuote writes v as a single-quoted string literal, doubling quotes.
func sqlQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", "''") + "'"
}

// parseNameText parses a possibly qualified name and returns it as source
// text: quoted parts keep their quotes so the name is written back with the
// same meaning (COLLATE "C", CHARACTER SET utf8mb4, COLLATE pg_catalog."default").
func (p *Parser) parseNameText(what string) (string, error) {
	var sb strings.Builder
	for {
		t := p.currentToken.Token
		switch {
		case t.Type == models.TokenTypeDoubleQuotedString:
			sb.WriteByte('"')
			sb.WriteString(strings.ReplaceAll(t.Value, `"`, `""`))
			sb.WriteByte('"')
		case t.Type == models.TokenTypeString || t.Type == models.TokenTypeSingleQuotedString:
			sb.WriteByte('\'')
			sb.WriteString(strings.ReplaceAll(t.Value, `'`, `''`))
			sb.WriteByte('\'')
		case p.isWordToken() && p.isQuotedIdentifierToken():
			q := byte('"')
			if p.isMySQLFamily() {
				q = '`'
			}
			sb.WriteByte(q)
			sb.WriteString(strings.ReplaceAll(t.Value, string(q), string(q)+string(q)))
			sb.WriteByte(q)
		case p.isWordToken():
			sb.WriteString(t.Value)
		default:
			return "", p.expectedError(what)
		}
		p.advance()
		if p.isType(models.TokenTypePeriod) {
			sb.WriteByte('.')
			p.advance()
			continue
		}
		return sb.String(), nil
	}
}

// parseGeneratedExpression parses the "(expression)" of a generated
// column and the optional STORED / VIRTUAL / PERSISTENT / PERSISTED word.
func (p *Parser) parseGeneratedExpression(c *ast.ColumnConstraint, needParens bool) error {
	if p.isType(models.TokenTypeLParen) {
		pos := p.currentLocation()
		p.advance() // Consume (
		expr, err := p.parseExpression()
		if err != nil {
			return err
		}
		if !p.isType(models.TokenTypeRParen) {
			return p.expectedError(") after generated column expression")
		}
		p.advance() // Consume )
		c.Expr = &ast.ParenthesizedExpression{Expr: expr, Pos: pos}
	} else {
		if needParens {
			return p.expectedError("( for generated column expression")
		}
		expr, err := p.parseExpression()
		if err != nil {
			return err
		}
		c.Expr = expr
		c.ExprBare = true
	}
	for _, kw := range [...]string{"STORED", "VIRTUAL", "PERSISTENT", "PERSISTED"} {
		if p.isUnquotedWord(kw) {
			c.Keyword = kw
			p.advance()
			break
		}
	}
	return nil
}

// parseGeneratedConstraint parses GENERATED {ALWAYS | BY DEFAULT [ON NULL]}
// AS {IDENTITY [(options)] | (expression) [STORED | VIRTUAL] | ROW START |
// ROW END}. The current token is GENERATED.
func (p *Parser) parseGeneratedConstraint(c *ast.ColumnConstraint) error {
	p.advance() // Consume GENERATED
	always, byDefault, onNull := false, false, false
	switch {
	case p.isUnquotedWord("ALWAYS"):
		always = true
		p.advance()
	case p.isUnquotedWord("BY"):
		p.advance() // Consume BY
		if !p.isType(models.TokenTypeDefault) {
			return p.expectedError("DEFAULT after GENERATED BY")
		}
		p.advance() // Consume DEFAULT
		byDefault = true
		if p.isType(models.TokenTypeOn) && p.peekToken().Token.Type == models.TokenTypeNull {
			p.advance() // Consume ON
			p.advance() // Consume NULL
			onNull = true
		}
	}
	if !p.isType(models.TokenTypeAs) {
		return p.expectedError("AS after GENERATED [ALWAYS]")
	}
	p.advance() // Consume AS
	switch {
	case p.isUnquotedWord("IDENTITY") && (always || byDefault):
		p.advance() // Consume IDENTITY
		switch {
		case always:
			c.Type = "GENERATED ALWAYS AS IDENTITY"
		case onNull:
			c.Type = "GENERATED BY DEFAULT ON NULL AS IDENTITY"
		default:
			c.Type = "GENERATED BY DEFAULT AS IDENTITY"
		}
		if p.isType(models.TokenTypeLParen) {
			args, err := p.parseTypeArgsString()
			if err != nil {
				return err
			}
			c.Args = args
		}
		return nil
	case p.isType(models.TokenTypeRow) && !byDefault:
		// MariaDB system-versioned columns: GENERATED ALWAYS AS ROW START | END.
		p.advance() // Consume ROW
		rowRole := strings.ToUpper(p.currentToken.Token.Value)
		if rowRole != "START" && rowRole != "END" {
			return p.expectedError("START or END after GENERATED [ALWAYS] AS ROW")
		}
		p.advance() // Consume START or END
		c.Type = "GENERATED ALWAYS AS ROW " + rowRole
		if p.isUnquotedWord("HIDDEN") && p.dialectAllows(dialect.SQLServer) {
			// SQL Server temporal period columns: ... ROW START HIDDEN.
			c.Keyword = "HIDDEN"
			p.advance()
		}
		return nil
	case p.isType(models.TokenTypeLParen) && (always || byDefault):
		c.Type = "GENERATED ALWAYS AS"
		return p.parseGeneratedExpression(c, true)
	}
	if always && p.dialectTyped == dialect.SQLServer {
		switch p.wordAt(0) {
		case "TRANSACTION_ID", "SEQUENCE_NUMBER", "SUSER_SID", "SUSER_SNAME":
			return p.parseSQLServerGeneratedColumn(c)
		}
	}
	return p.expectedError("IDENTITY, ROW or ( after GENERATED [ALWAYS] AS")
}

// parseColumnConstraintExt parses the constraints beyond the SQL-standard
// ones: COLLATE, ON UPDATE, generated and identity columns, COMMENT,
// CHARACTER SET, INVISIBLE, SRID, DEFERRABLE / INITIALLY, and the ClickHouse
// MATERIALIZED / ALIAS / EPHEMERAL / CODEC / TTL clauses into c, the empty
// constraint to fill. It reports false, with no error, when the current token
// starts none of them.
func (p *Parser) parseColumnConstraintExt(c *ast.ColumnConstraint) (bool, error) {
	t := p.currentToken.Token
	switch {
	case t.Type == models.TokenTypeCollate:
		p.advance() // Consume COLLATE
		name, err := p.parseNameText("collation name after COLLATE")
		if err != nil {
			return false, err
		}
		c.Type, c.Value = "COLLATE", name
		return true, nil

	case t.Type == models.TokenTypeOn && p.peekValueIs(1, "UPDATE") &&
		p.dialectAllows(dialect.MySQL, dialect.MariaDB):
		p.advance() // Consume ON
		p.advance() // Consume UPDATE
		expr, err := p.parseExpression()
		if err != nil {
			return false, err
		}
		c.Type, c.Expr = "ON UPDATE", expr
		return true, nil

	case (t.Type == models.TokenTypeWith || p.isUnquotedWord("WITHOUT")) &&
		p.peekValueIs(1, "SYSTEM") && p.peekValueIs(2, "VERSIONING") && p.dialectAllows(dialect.MariaDB):
		// MariaDB: [WITH | WITHOUT] SYSTEM VERSIONING on a column.
		c.Type = strings.ToUpper(t.Value) + " SYSTEM VERSIONING"
		p.advance() // Consume WITH / WITHOUT
		p.advance() // Consume SYSTEM
		p.advance() // Consume VERSIONING
		return true, nil

	case t.Type == models.TokenTypeAs:
		// MySQL, MariaDB, SQLite, Oracle: AS (expr) [STORED | VIRTUAL];
		// SQL Server computed column: AS expr [PERSISTED].
		p.advance() // Consume AS
		c.Type = "AS"
		if err := p.parseGeneratedExpression(c, p.dialectTyped != dialect.SQLServer); err != nil {
			return false, err
		}
		return true, nil
	}

	if !p.isWordToken() || p.isQuotedIdentifierToken() {
		return false, nil
	}
	switch {
	case p.isUnquotedWord("GENERATED"):
		if err := p.parseGeneratedConstraint(c); err != nil {
			return false, err
		}
		return true, nil

	case p.isUnquotedWord("COMMENT") && p.dialectAllows(dialect.MySQL, dialect.MariaDB, dialect.ClickHouse, dialect.Snowflake):
		p.advance() // Consume COMMENT
		if !p.isStringLiteral() {
			return false, p.expectedError("string after COMMENT")
		}
		text := p.currentToken.Token.Value
		p.advance()
		c.Type, c.Expr = "COMMENT", p.newStringLiteral(text)
		return true, nil

	case (p.isUnquotedWord("CHARACTER") && p.peekValueIs(1, "SET") || p.isUnquotedWord("CHARSET")) &&
		p.dialectAllows(dialect.MySQL, dialect.MariaDB):
		if p.isUnquotedWord("CHARSET") {
			c.Keyword = "CHARSET"
		} else {
			p.advance() // Consume CHARACTER
		}
		p.advance() // Consume SET / CHARSET
		if p.isType(models.TokenTypeEq) {
			p.advance()
		}
		name, err := p.parseNameText("character set name")
		if err != nil {
			return false, err
		}
		c.Type, c.Value = "CHARACTER SET", name
		return true, nil

	case (p.isUnquotedWord("INVISIBLE") || p.isUnquotedWord("VISIBLE")) &&
		p.dialectAllows(dialect.MySQL, dialect.MariaDB, dialect.Oracle, dialect.Generic):
		c.Type = strings.ToUpper(t.Value)
		p.advance()
		return true, nil

	case t.Type == models.TokenTypeUsing && p.duckDB() && p.peekValueIs(1, "COMPRESSION"):
		// DuckDB: USING COMPRESSION method.
		p.advance() // Consume USING
		p.advance() // Consume COMPRESSION
		if !p.isWordToken() || p.isQuotedIdentifierToken() {
			return false, p.expectedError("compression method after USING COMPRESSION")
		}
		c.Type, c.Value = "USING COMPRESSION", p.currentToken.Token.Value
		p.advance()
		return true, nil

	case p.isUnquotedWord("SPARSE") && p.dialectAllows(dialect.SQLServer):
		// SQL Server: SPARSE column attribute.
		c.Type = "SPARSE"
		p.advance()
		return true, nil

	case len(t.Value) == len("STORAGE") && p.IsPostgreSQL() && p.isWord("STORAGE"):
		return p.postgresColumnStorage(c)
	case p.IsPostgreSQL() && p.isWord("COMPRESSION"):
		return p.postgresCompression(c)
	case p.isUnquotedWord("COMPRESSED") && p.dialectAllows(dialect.MariaDB):
		// MariaDB: COMPRESSED[=algorithm] column attribute.
		c.Type = "COMPRESSED"
		p.advance()
		if p.isType(models.TokenTypeEq) {
			p.advance()
			if !p.isWordToken() || p.isQuotedIdentifierToken() {
				return false, p.expectedError("compression method after COMPRESSED=")
			}
			c.Value = p.currentToken.Token.Value
			p.advance()
		}
		return true, nil

	case p.isUnquotedWord("SRID") && p.dialectAllows(dialect.MySQL):
		return true, p.parseSpatialReference(c)

	case p.isUnquotedWord("OPTIONS") && p.peekTypeAt(1) == models.TokenTypeLParen && p.IsBigQuery():
		// BigQuery: OPTIONS (name = value, ...) on a column.
		p.advance() // Consume OPTIONS
		args, err := p.parseNamedOptionArgs()
		if err != nil {
			return false, err
		}
		c.Type, c.Expr = "OPTIONS", &ast.TupleExpression{Expressions: args}
		return true, nil

	case p.isUnquotedWord("ENCRYPT") && p.dialectAllows(dialect.Oracle, dialect.Generic):
		// Oracle Transparent Data Encryption: ENCRYPT [USING 'alg']
		// [IDENTIFIED BY password] ['integrity alg'] [[NO] SALT].
		p.advance() // Consume ENCRYPT
		args, err := p.parseEncryptOptions()
		if err != nil {
			return false, err
		}
		c.Type, c.Args = "ENCRYPT", args
		return true, nil

	case p.isUnquotedWord("ENCODE") && p.dialectAllows(dialect.Redshift, dialect.Generic):
		// Redshift: ENCODE compression_encoding.
		p.advance() // Consume ENCODE
		if !p.isWordToken() || p.isQuotedIdentifierToken() {
			return false, p.expectedError("compression encoding after ENCODE")
		}
		c.Type, c.Value = "ENCODE", strings.ToUpper(p.currentToken.Token.Value)
		p.advance()
		return true, nil

	case (p.isUnquotedWord("DISTKEY") || p.isUnquotedWord("SORTKEY")) && p.dialectAllows(dialect.Redshift, dialect.Generic):
		// Redshift: the column is the table's distribution or sort key.
		c.Type = strings.ToUpper(t.Value)
		p.advance()
		return true, nil

	case p.isUnquotedWord("IDENTITY") && p.dialectAllows(dialect.SQLServer, dialect.Snowflake, dialect.Redshift, dialect.Generic):
		p.advance() // Consume IDENTITY
		if p.dialectTyped == dialect.Redshift && !p.isType(models.TokenTypeLParen) {
			// Redshift writes IDENTITY(seed, step); the arguments are required.
			return false, p.expectedError("(seed, step) after IDENTITY")
		}
		c.Type = "IDENTITY"
		return true, p.parseCoverageIdentityOptions(c)

	case p.isUnquotedWord("DEFERRABLE") && p.dialectAllows(dialect.PostgreSQL, dialect.SQLite, dialect.Oracle, dialect.Redshift, dialect.Snowflake, dialect.Generic):
		p.advance()
		c.Type = "DEFERRABLE"
		return true, nil

	case p.isUnquotedWord("INITIALLY") && (p.peekValueIs(1, "DEFERRED") || p.peekValueIs(1, "IMMEDIATE")) &&
		p.dialectAllows(dialect.PostgreSQL, dialect.SQLite, dialect.Oracle, dialect.Redshift, dialect.Snowflake, dialect.Generic):
		p.advance() // Consume INITIALLY
		c.Type = "INITIALLY " + strings.ToUpper(p.currentToken.Token.Value)
		p.advance()
		return true, nil
	}

	if p.dialectTyped == dialect.ClickHouse {
		return p.parseClickHouseColumnClause(c)
	}
	return false, nil
}

// parseClickHouseColumnClause parses the ClickHouse column clauses that
// follow the type: MATERIALIZED expr, ALIAS expr, EPHEMERAL [expr],
// CODEC(...) and TTL expr. DEFAULT and COMMENT are shared with other dialects
// and handled elsewhere.
func (p *Parser) parseClickHouseColumnClause(c *ast.ColumnConstraint) (bool, error) {
	switch {
	case p.isUnquotedWord("MATERIALIZED") || p.isUnquotedWord("ALIAS") || p.isUnquotedWord("TTL"):
		c.Type = strings.ToUpper(p.currentToken.Token.Value)
		p.advance()
		expr, err := p.parseExpression()
		if err != nil {
			return false, err
		}
		c.Expr = expr
		return true, nil
	case p.isUnquotedWord("EPHEMERAL"):
		c.Type = "EPHEMERAL"
		p.advance()
		if !p.isAnyType(models.TokenTypeComma, models.TokenTypeRParen, models.TokenTypeSemicolon, models.TokenTypeEOF) &&
			!p.isUnquotedWord("CODEC") && !p.isUnquotedWord("COMMENT") && !p.isUnquotedWord("TTL") {
			expr, err := p.parseExpression()
			if err != nil {
				return false, err
			}
			c.Expr = expr
		}
		return true, nil
	case p.isUnquotedWord("STATISTICS"):
		return p.parseClickHouseColumnStatistics(c)
	case p.isUnquotedWord("CODEC") && p.peekToken().Token.Type == models.TokenTypeLParen:
		p.advance() // Consume CODEC
		args, err := p.parseTypeArgsString()
		if err != nil {
			return false, err
		}
		c.Type, c.Args = "CODEC", args
		return true, nil
	}
	return false, nil
}

// parseDeferrableClause parses the optional [NOT] DEFERRABLE and INITIALLY
// {DEFERRED | IMMEDIATE} clauses that end a table constraint and returns them
// normalised to upper case, or "".
func (p *Parser) parseDeferrableClause() string {
	if !p.dialectAllows(dialect.PostgreSQL, dialect.SQLite, dialect.Oracle, dialect.Redshift, dialect.Snowflake, dialect.Generic) {
		return ""
	}
	var parts []string
	for {
		switch {
		case p.isUnquotedWord("DEFERRABLE"):
			parts = append(parts, "DEFERRABLE")
			p.advance()
		case p.isType(models.TokenTypeNot) && p.peekValueIs(1, "DEFERRABLE"):
			parts = append(parts, "NOT DEFERRABLE")
			p.advance()
			p.advance()
		case p.isUnquotedWord("INITIALLY") && (p.peekValueIs(1, "DEFERRED") || p.peekValueIs(1, "IMMEDIATE")):
			p.advance()
			parts = append(parts, "INITIALLY "+strings.ToUpper(p.currentToken.Token.Value))
			p.advance()
		default:
			return strings.Join(parts, " ")
		}
	}
}
