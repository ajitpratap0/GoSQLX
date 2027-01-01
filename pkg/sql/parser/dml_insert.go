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

// Package parser - dml_insert.go
// INSERT statement parsing: INSERT, ON CONFLICT, ON DUPLICATE KEY UPDATE, RETURNING, OUTPUT.

package parser

import (
	"fmt"
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// parseInsertStatement parses an INSERT statement
func (p *Parser) parseInsertStatement() (ast.Statement, error) {
	// We've already consumed the INSERT token in matchType
	stmt := &ast.InsertStatement{}

	// Oracle and Snowflake multi-table insert: INSERT ALL ... / INSERT FIRST ...
	if (p.dialect == string(keywords.DialectOracle) || p.dialect == string(keywords.DialectSnowflake)) &&
		(p.isType(models.TokenTypeAll) || p.isTokenMatch("FIRST")) {
		return p.parseMultiTableInsert(stmt)
	}

	if !p.isType(models.TokenTypeInto) {
		if modifiers := p.parseDMLModifiers(dmlInsert); len(modifiers) > 0 {
			stmt.EnsureExtras().Modifiers = modifiers
		}
	}

	// SQL Server INSERT permits TOP (expression) [PERCENT], without WITH TIES.
	if p.IsSQLServer() && p.isUnquotedWord("TOP") {
		top, err := p.parseTopClause()
		if err != nil {
			return nil, err
		}
		if !top.Parenthesized || top.WithTies {
			return nil, p.expectedError("TOP (expression) [PERCENT] in INSERT")
		}
		stmt.EnsureExtras().Top = top
	}

	// Parse INTO. SQL Server, MySQL, MariaDB and BigQuery make it optional.
	if p.isType(models.TokenTypeInto) {
		p.advance() // Consume INTO
	} else if p.dialect != string(keywords.DialectSQLServer) && !p.isMySQLFamily() && p.dialect != string(keywords.DialectBigQuery) {
		return nil, p.expectedError("INTO")
	}

	// ClickHouse: INSERT INTO TABLE t ... (TABLE is optional noise before
	// the name; a table named table is followed by "(", VALUES or similar).
	if p.dialect == string(keywords.DialectClickHouse) && p.isType(models.TokenTypeTable) && p.isInsertTableKeyword() {
		p.advance() // Consume TABLE
		stmt.EnsureExtras().TableKeyword = true
	}

	// ClickHouse: INSERT INTO FUNCTION table_function(...)
	if p.dialect == string(keywords.DialectClickHouse) && p.isTokenMatch("FUNCTION") &&
		p.peekToken().Token.Type != models.TokenTypeLParen {
		p.advance() // Consume FUNCTION
		name := p.currentToken.Token.Value
		if !p.isWordToken() {
			return nil, p.expectedError("table function name")
		}
		p.advance()
		if !p.isType(models.TokenTypeLParen) {
			return nil, p.expectedError("(")
		}
		fn, err := p.parseTableFunctionArguments(name)
		if err != nil {
			return nil, err
		}
		stmt.EnsureExtras().TableFunction = fn
		if p.isType(models.TokenTypePartition) {
			if err := p.parseInsertFunctionPartition(stmt); err != nil {
				return nil, err
			}
		}
	} else {
		// Parse table name (supports schema.table qualification and double-quoted identifiers)
		from, noted := p.currentPos, p.hasLostDelimiter
		tableName, tableQuote, err := p.parseTargetTableNameQuoted()
		if err != nil {
			return nil, p.qualifiedNameError(err, "table name")
		}
		stmt.TableName = tableName
		if p.hasLostDelimiter != noted {
			stmt.SetTableNameDots(p.recoverNameDots(from))
		}
		if tableQuote != 0 {
			stmt.EnsureExtras().TableNameQuote = tableQuote
		}
	}

	if p.IsSQLServer() && p.isType(models.TokenTypeWith) && p.peekTypeAt(1) == models.TokenTypeLParen {
		hints, err := p.parseTableHints()
		if err != nil {
			return nil, err
		}
		stmt.EnsureExtras().TableHints = hints
	}
	// PostgreSQL: INSERT INTO t AS u [(cols)] ... — the target-table alias.
	// AS is required (a bare alias is invalid SQL for INSERT), so AS here is
	// unambiguous and accepted regardless of dialect.
	if p.isType(models.TokenTypeAs) {
		p.advance() // Consume AS
		if !p.isIdentifier() && !(p.IsPostgreSQL() && p.isNonReservedAliasKeyword()) || p.isReservedTopName() {
			return nil, p.expectedError("alias after AS")
		}
		x := stmt.EnsureExtras()
		x.TableAlias = p.currentToken.Token.Value
		x.TableAliasQuote = p.currentNameQuote()
		p.advance()
	} else if p.IsOracle() && stmt.TableName != "" && p.isDMLTargetAlias() && !p.isInsertOverriding() &&
		(tableQuoteOf(stmt) != 0 || !strings.EqualFold(stmt.TableName, "TABLE")) {
		// Oracle: INSERT INTO t x (cols) ... - the alias takes no AS. TABLE
		// is reserved in Oracle, so "INSERT INTO TABLE events" is not a
		// table named TABLE with an alias (ORA-00903); main's leniency for
		// a target named table is kept, but it takes no alias.
		x := stmt.EnsureExtras()
		x.TableAlias = p.currentToken.Token.Value
		x.TableAliasQuote = p.currentNameQuote()
		x.TableAliasBare = true
		p.advance()
	}

	// MySQL / MariaDB: INSERT INTO t PARTITION (p0, p1) ...
	if p.isMySQLFamily() && p.isType(models.TokenTypePartition) && p.peekToken().Token.Type == models.TokenTypeLParen {
		parts, err := p.parseInsertPartitions()
		if err != nil {
			return nil, err
		}
		stmt.EnsureExtras().Partitions = parts
	}

	// DuckDB: INSERT INTO t BY {NAME | POSITION} [(cols)] ...
	if p.duckDB() {
		if by := p.parseDuckDBMatchBy(); by != ast.ColumnMatchDefault {
			stmt.EnsureExtras().By = by
		}
	}

	// Parse column list if present
	stmt.Columns = make([]ast.Expression, 0)
	if p.isType(models.TokenTypeLParen) && !p.isInsertQueryParenStart() {
		cols, err := p.parseInsertColumnList()
		if err != nil {
			return nil, err
		}
		stmt.Columns = cols
		stmt.EmptyColumnList = len(cols) == 0
	}

	// Parse SQL Server OUTPUT clause (between column list and VALUES).
	// Accept OUTPUT regardless of dialect — the keyword is unambiguous here
	// and allows dialect-agnostic parsing of T-SQL INSERT statements.
	if equalsUpper(p.currentToken.Token.Value, "OUTPUT") {
		var err error
		var into *ast.OutputInto
		stmt.Output, into, err = p.parseDMLOutputClause()
		if into != nil {
			stmt.EnsureExtras().OutputInto = into
		}
		if err != nil {
			return nil, err
		}
	}

	if p.dialect == string(keywords.DialectClickHouse) {
		// ClickHouse: INSERT INTO t [(cols)] SETTINGS k = v, ... VALUES ...
		if p.isSettingsKeyword() {
			settings, err := p.parseInsertSettings()
			if err != nil {
				return nil, err
			}
			stmt.EnsureExtras().Settings = settings
		}
		if p.isType(models.TokenTypeFrom) && p.wordAt(1) == "INFILE" {
			return p.parseClickHouseInfile(stmt)
		}
		// ClickHouse-only: INSERT INTO t [(cols)] FORMAT <name> with the
		// data payload being external (network / file). There is no VALUES
		// or SELECT to follow.
		if p.isTokenMatch("FORMAT") {
			if err := p.parseInsertFormat(stmt); err != nil {
				return nil, err
			}
			return stmt, nil
		}
	}

	// PostgreSQL: OVERRIDING {SYSTEM | USER} VALUE. Only the ASCII letters
	// fold to those of OVERRIDING, so the length test skips the EqualFold
	// call for every other word.
	if v := p.currentToken.Token.Value; len(v) == len("OVERRIDING") && p.isTokenMatch("OVERRIDING") {
		p.advance() // Consume OVERRIDING
		switch {
		case p.isTokenMatch("SYSTEM"):
			stmt.EnsureExtras().Overriding = "SYSTEM"
		case p.isTokenMatch("USER"):
			stmt.EnsureExtras().Overriding = "USER"
		default:
			return nil, p.expectedError("SYSTEM or USER")
		}
		p.advance()
		if !p.isTokenMatch("VALUE") {
			return nil, p.expectedError("VALUE")
		}
		p.advance() // Consume VALUE
	}

	switch {
	case p.isSubqueryStart(), p.isInsertQueryParenStart():
		// INSERT ... SELECT, INSERT ... WITH cte AS (...) SELECT (#537), or a
		// parenthesized query INSERT INTO t [(cols)] (SELECT ...) (#610).
		qe, err := p.parseInsertQuery()
		if err != nil {
			return nil, err
		}
		stmt.Query = qe
	case p.isType(models.TokenTypeValues):
		p.advance() // Consume VALUES
		if p.isHostListParam() {
			// VALUES %s, which the driver replaces by all the rows.
			rows, err := p.parsePrimaryExpression()
			if err != nil {
				return nil, err
			}
			stmt.Values = [][]ast.Expression{{rows}}
			stmt.EnsureExtras().ValuesParam = true
			break
		}
		prevClause := p.insertClause
		p.insertClause = insertClauseValues
		values, rowForm, err := p.parseInsertValueRowsForm(p.IsMySQL())
		p.insertClause = prevClause
		if err != nil {
			return nil, err
		}
		stmt.Values = values
		if rowForm {
			stmt.EnsureExtras().ValuesRow = true
		}
	case p.IsSQLServer() && (p.isUnquotedWord("EXEC") || p.isUnquotedWord("EXECUTE")):
		// SQL Server INSERT ... EXEC procedure [args].
		exec, err := p.parseInsertExec()
		if err != nil {
			return nil, err
		}
		stmt.EnsureExtras().Exec = exec
	case p.isType(models.TokenTypeDefault) && p.peekToken().Token.Type == models.TokenTypeValues:
		// INSERT INTO t DEFAULT VALUES (PostgreSQL, SQL Server, SQLite).
		if len(stmt.Columns) > 0 {
			return nil, goerrors.InvalidSyntaxError(
				"DEFAULT VALUES cannot follow a column list",
				p.currentLocation(),
				"",
			)
		}
		p.advance() // Consume DEFAULT
		p.advance() // Consume VALUES
		stmt.DefaultValues = true
	case p.isType(models.TokenTypeSet) && (p.isMySQLFamily() || p.IsOracle()):
		// MySQL/MariaDB and Oracle 23ai INSERT INTO t SET col = expr, ... -
		// stored as Columns plus one Values row; SetSyntax keeps the source
		// form.
		if len(stmt.Columns) > 0 {
			return nil, p.expectedError("VALUES or SELECT after a column list")
		}
		p.advance() // Consume SET
		cols, row, err := p.parseInsertSetList()
		if err != nil {
			return nil, err
		}
		stmt.Columns = cols
		stmt.Values = [][]ast.Expression{row}
		stmt.SetSyntax = true
	default:
		return nil, p.expectedError("VALUES, SELECT, or WITH")
	}

	// MySQL 8.0.19+: VALUES (...) AS row_alias [(col_alias, ...)]
	if p.isType(models.TokenTypeAs) && p.isMySQLFamily() && stmt.Query == nil {
		if err := p.parseInsertRowAlias(stmt); err != nil {
			return nil, err
		}
	}

	// Oracle 23ai INSERT ... SET takes only Oracle's own continuations
	// (RETURNING ... INTO, LOG ERRORS); the MySQL and PostgreSQL upsert
	// clauses are not part of it.
	oracleSet := stmt.SetSyntax && p.IsOracle()

	// Parse ON CONFLICT clause (PostgreSQL) or ON DUPLICATE KEY UPDATE (MySQL)
	if p.isType(models.TokenTypeOn) {
		next := p.peekToken().Token.Value
		if oracleSet && (equalsUpper(next, "CONFLICT") || equalsUpper(next, "DUPLICATE")) {
			return nil, goerrors.UnsupportedFeatureError(
				"ON "+strings.ToUpper(next)+" after Oracle INSERT ... SET",
				p.currentLocation(), "",
			)
		}
		if equalsUpper(next, "CONFLICT") {
			p.advance() // Consume ON
			p.advance() // Consume CONFLICT
			var err error
			stmt.OnConflict, err = p.parseOnConflictClause()
			if err != nil {
				return nil, err
			}
			if p.IsSQLite() {
				if err := p.sqliteConflicts(stmt); err != nil {
					return nil, err
				}
			}
		} else if equalsUpper(next, "DUPLICATE") {
			p.advance() // Consume ON
			p.advance() // Consume DUPLICATE
			// Expect KEY
			if !p.isTokenMatch("KEY") && !p.isType(models.TokenTypeKey) {
				return nil, p.expectedError("KEY")
			}
			p.advance() // Consume KEY
			// Expect UPDATE
			if !p.isType(models.TokenTypeUpdate) {
				return nil, p.expectedError("UPDATE")
			}
			p.advance() // Consume UPDATE
			var err error
			stmt.OnDuplicateKey, err = p.parseOnDuplicateKeyUpdateClause()
			if err != nil {
				return nil, err
			}
		}
	}

	// Parse RETURNING clause if present (PostgreSQL, SQLite, MariaDB, Oracle INTO)
	if p.isReturningKeyword() {
		var err error
		var into []ast.Expression
		var aliases []ast.ReturningAlias
		stmt.Returning, into, err = p.parseReturningClause(&aliases)
		if aliases != nil {
			stmt.EnsureExtras().ReturningAliases = aliases
		}
		if len(into) > 0 {
			stmt.EnsureExtras().ReturningInto = into
		}
		if err != nil {
			return nil, err
		}
		if oracleSet && len(into) == 0 {
			// Oracle's RETURNING always names its INTO targets.
			return nil, p.expectedError("INTO after the RETURNING list")
		}
	}

	// Oracle error logging clause: LOG ERRORS [INTO t] [(tag)] [REJECT LIMIT n]
	if p.IsOracle() && p.isUnquotedWord("LOG") && p.peekValueIs(1, "ERRORS") {
		var err error
		if stmt.EnsureExtras().LogErrors, err = p.parseLogErrors(); err != nil {
			return nil, err
		}
	}

	// ClickHouse INSERT ... VALUES (...) FORMAT <name> trailing format hint.
	if p.dialect == string(keywords.DialectClickHouse) && p.isTokenMatch("FORMAT") {
		if err := p.parseInsertFormat(stmt); err != nil {
			return nil, err
		}
	}
	return stmt, nil
}

// parseInsertSettings parses the ClickHouse "SETTINGS name = expr, ..." of
// an INSERT; the current token must be SETTINGS. Unlike the SELECT settings
// list it leaves a following FORMAT clause to the caller, which stores it.
func (p *Parser) parseInsertSettings() ([]ast.QuerySetting, error) {
	p.advance() // Consume SETTINGS
	return p.parseSettingPairs()
}

func (p *Parser) parseSettingPairs() ([]ast.QuerySetting, error) {
	var settings []ast.QuerySetting
	for {
		if !p.isQuerySettingName() {
			return nil, p.expectedError("setting name")
		}
		pos := p.currentLocation()
		name := p.currentToken.Token.Value
		p.advance()
		if !p.isType(models.TokenTypeEq) {
			return nil, p.expectedError("=")
		}
		p.advance() // Consume =
		value, err := p.parseClickHouseSettingValue()
		if err != nil {
			return nil, err
		}
		settings = append(settings, ast.QuerySetting{Name: name, Value: value, Pos: pos})
		if !p.isType(models.TokenTypeComma) {
			return settings, nil
		}
		p.advance() // Consume ,
	}
}

// parseInsertFormat parses the ClickHouse "FORMAT name" of an INSERT; the
// current token must be FORMAT. The name may tokenize as a keyword (Values).
func (p *Parser) parseInsertFormat(stmt *ast.InsertStatement) error {
	p.advance() // Consume FORMAT
	if !p.isWordToken() {
		return p.expectedError("format name after FORMAT")
	}
	stmt.EnsureExtras().DataFormat = p.currentToken.Token.Value
	p.advance()
	return p.parseInsertInlineData(stmt)
}

// parseInsertInlineData consumes the data that follows "FORMAT name" up to
// the end of the statement (ClickHouse INSERT INTO t FORMAT JSONEachRow
// {...}) and stores it as written. The token stream only keeps the position
// of each token, so the layout between tokens is rebuilt from those
// positions: line breaks and runs of spaces are kept, but a tab cannot be
// told from a space, so the tab-separated formats are refused rather than
// written back altered.
func (p *Parser) parseInsertInlineData(stmt *ast.InsertStatement) error {
	if p.isAnyType(models.TokenTypeSemicolon, models.TokenTypeEOF) {
		return nil
	}
	format := stmt.DialectExtras().DataFormat
	if inlineDataFormatNeedsTabs(format) {
		return goerrors.UnsupportedFeatureError(
			"inline data after FORMAT "+format+" (tabs in the data cannot be preserved)", p.currentLocation(), "")
	}
	var sb strings.Builder
	prev := p.tokens[p.currentPos-1]
	first := true
	for !p.isAnyType(models.TokenTypeSemicolon, models.TokenTypeEOF) {
		tok := p.currentToken
		switch {
		case prev.End.Line == 0 || tok.Start.Line == 0:
			sb.WriteByte(' ')
		case tok.Start.Line > prev.End.Line:
			for l := prev.End.Line; l < tok.Start.Line; l++ {
				sb.WriteByte('\n')
			}
			if !first {
				for c := 1; c < tok.Start.Column; c++ {
					sb.WriteByte(' ')
				}
			}
		default:
			for c := prev.End.Column; c < tok.Start.Column; c++ {
				sb.WriteByte(' ')
			}
		}
		if first && sb.Len() == 0 {
			sb.WriteByte(' ')
		}
		first = false
		p.writeTokenSource(&sb, tok)
		prev = *tok
		p.advance()
	}
	stmt.EnsureExtras().InlineData = sb.String()
	return nil
}

// inlineDataFormatNeedsTabs reports whether the ClickHouse input format
// separates fields with tabs, which the token stream cannot reproduce.
func inlineDataFormatNeedsTabs(format string) bool {
	f := strings.ToUpper(format)
	return strings.HasPrefix(f, "TABSEPARATED") || strings.HasPrefix(f, "TSV") ||
		strings.HasPrefix(f, "TSKV") || strings.HasPrefix(f, "CUSTOMSEPARATED") ||
		strings.HasPrefix(f, "TEMPLATE")
}

// isInsertTableKeyword reports whether the current TABLE is the keyword of
// INSERT INTO TABLE name, rather than a table named table.
func (p *Parser) isInsertTableKeyword() bool {
	next := p.peekToken().Token
	switch next.Type {
	case models.TokenTypeLParen, models.TokenTypeValues, models.TokenTypeSelect, models.TokenTypeWith, models.TokenTypeFrom,
		models.TokenTypeSemicolon, models.TokenTypeEOF, models.TokenTypeComma, models.TokenTypePeriod:
		return false
	}
	return !equalsUpper(next.Value, "FORMAT") && !equalsUpper(next.Value, "SETTINGS")
}

// parseInsertPartitions parses the MySQL / MariaDB "PARTITION (p0, p1)" list
// of INSERT; the current token must be PARTITION.
func (p *Parser) parseInsertPartitions() ([]*ast.Identifier, error) {
	p.advance() // Consume PARTITION
	p.advance() // Consume (
	var parts []*ast.Identifier
	for {
		if !p.isIdentifier() && !p.isNonReservedKeyword() {
			return nil, p.expectedError("partition name")
		}
		part := p.parseColumnName()
		if part == nil {
			return nil, p.expectedError("partition name")
		}
		parts = append(parts, part)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	return parts, nil
}

// parseInsertExec parses the SQL Server INSERT ... EXEC source:
//
//	EXEC | EXECUTE [@ret =] { proc | @proc_var } [arg [, arg ...]]
//	EXEC | EXECUTE ( string_expression )
//
// An argument is a value, DEFAULT or @name = value | DEFAULT, each optionally
// followed by OUTPUT or OUT. The current token is EXEC or EXECUTE.
func (p *Parser) parseInsertExec() (*ast.ExecStatement, error) {
	exec := &ast.ExecStatement{Keyword: strings.ToUpper(p.currentToken.Token.Value)}
	exec.Pos = p.currentLocation()
	p.advance() // Consume EXEC / EXECUTE

	if p.isType(models.TokenTypePlaceholder) && p.peekToken().Token.Type == models.TokenTypeEq {
		exec.ReturnVar = p.currentToken.Token.Value
		p.advance() // Consume @ret
		p.advance() // Consume =
	}
	switch {
	case p.isType(models.TokenTypeLParen):
		p.advance() // Consume (
		expr, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )
		exec.Dynamic = []ast.Expression{expr}
		return exec, nil
	case p.isType(models.TokenTypePlaceholder):
		exec.ModuleVar = p.currentToken.Token.Value
		p.advance()
	default:
		from, noted := p.currentPos, p.hasLostDelimiter
		name, quote, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return nil, p.qualifiedNameError(err, "procedure name")
		}
		exec.Module = ast.ObjectName{Name: name, Quote: quote}
		if p.hasLostDelimiter != noted {
			exec.Module.SetNameDots(p.recoverNameDots(from))
		}
	}

	for !p.isAnyType(models.TokenTypeSemicolon, models.TokenTypeEOF) && !p.isInsertExecEnd() {
		arg, err := p.parseExecArg()
		if err != nil {
			return nil, err
		}
		exec.Args = append(exec.Args, arg)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume ,
	}
	return exec, nil
}

// parseExecArg is shared by INSERT EXEC and standalone EXEC.
func (p *Parser) parseExecArg() (*ast.ExecArg, error) {
	arg := &ast.ExecArg{Pos: p.currentLocation()}
	if p.isType(models.TokenTypePlaceholder) && p.peekToken().Token.Type == models.TokenTypeEq {
		arg.Name = p.currentToken.Token.Value
		p.advance() // Consume @name
		p.advance() // Consume =
	}
	if p.isType(models.TokenTypeDefault) && !isDefaultFunction(p.peekToken().Token.Type) {
		p.advance() // Consume DEFAULT
		arg.Default = true
	} else {
		value, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		arg.Value = value
	}
	if p.isUnquotedWord("OUTPUT") || p.isUnquotedWord("OUT") {
		arg.Output = true
		p.advance()
	}
	return arg, nil
}

// isDefaultFunction reports whether DEFAULT followed by a token of type t is
// an expression (DEFAULT(col), default.col) rather than the DEFAULT keyword.
func isDefaultFunction(t models.TokenType) bool {
	return t == models.TokenTypeLParen || t == models.TokenTypePeriod
}

// isInsertExecEnd reports whether the current token ends the INSERT ... EXEC
// statement without a semicolon: the next T-SQL statement starts here.
func (p *Parser) isInsertExecEnd() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeSelect, models.TokenTypeInsert, models.TokenTypeUpdate,
		models.TokenTypeDelete, models.TokenTypeWith, models.TokenTypeCreate,
		models.TokenTypeDrop, models.TokenTypeAlter:
		return true
	}
	return p.isTSQLStatementStart()
}

// parseInsertQuery parses the query source of INSERT ... SELECT.
func (p *Parser) parseInsertQuery() (ast.QueryExpression, error) {
	stmt, err := p.parseInsertSourceQuery()
	if err != nil {
		return nil, err
	}
	qe, ok := stmt.(ast.QueryExpression)
	if !ok {
		return nil, goerrors.InvalidSyntaxError(
			fmt.Sprintf("expected SELECT or set operation in INSERT ... SELECT, got %T", stmt),
			p.currentLocation(),
			"",
		).WithCause(ErrUnexpectedStatement)
	}
	return qe, nil
}

// parseInsertColumnList parses "(col, ...)" of an INSERT (or an OUTPUT INTO
// target, a REPLACE, a multi-table INTO). The current token must be '('.
// An empty list "()" (MySQL) is accepted. Keyword words are accepted as
// column names, since a column list holds only names.
func (p *Parser) parseInsertColumnList() ([]ast.Expression, error) {
	p.advance() // Consume (
	if p.IsClickHouse() && p.isAnyType(models.TokenTypeAsterisk, models.TokenTypeMul) {
		return p.parseClickHouseInsertStar()
	}
	columns := make([]ast.Expression, 0)
	if p.isType(models.TokenTypeRParen) && p.isMySQLFamily() {
		p.advance() // Consume )
		return columns, nil
	}
	for {
		if !p.isWordToken() {
			return nil, p.expectedError("column name")
		}
		if next := p.peekTypeAt(1); next == models.TokenTypePeriod && p.dialectTyped == dialect.ClickHouse ||
			p.IsPostgreSQL() && (next == models.TokenTypePeriod || next == models.TokenTypeLBracket) {
			col, err := p.parseAssignmentColumn()
			if err != nil {
				return nil, err
			}
			if p.dialectTyped == dialect.ClickHouse {
				p.marks |= markSourceForms
			}
			columns = append(columns, col)
		} else {
			columns = append(columns, p.currentColumnIdent())
			p.advance()
		}
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume comma
		if p.duckDB() && p.isType(models.TokenTypeRParen) {
			break
		}
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance() // Consume )
	return columns, nil
}

// parseInsertValueRows parses the rows after VALUES in the plain (...), (...)
// spelling; see parseInsertValueRowsForm.
func (p *Parser) parseInsertValueRows() ([][]ast.Expression, error) {
	rows, _, err := p.parseInsertValueRowsForm(false)
	return rows, err
}

// parseInsertValueRowsForm parses the rows after VALUES. With allowRow, the
// MySQL spelling VALUES ROW(...), ROW(...) is accepted; rowForm reports that
// it was used (every row then uses it). A comma that is not followed by
// another row is an error, except in DuckDB and in ClickHouse, whose reader skips an
// optional comma after every row; the formatter drops it there.
func (p *Parser) parseInsertValueRowsForm(allowRow bool) (values [][]ast.Expression, rowForm bool, err error) {
	values = make([][]ast.Expression, 0)
	for {
		hasRow := allowRow && p.isTokenMatch("ROW") && p.peekToken().Token.Type == models.TokenTypeLParen
		if len(values) == 0 {
			rowForm = hasRow
		} else if hasRow != rowForm {
			if rowForm {
				return nil, false, p.expectedError("ROW(")
			}
			return nil, false, p.expectedError("(")
		}
		if hasRow {
			p.advance() // Consume ROW
		}
		if !p.isType(models.TokenTypeLParen) {
			return nil, false, p.expectedError("(")
		}
		p.advance() // Consume (

		// Parse one row of values
		row := make([]ast.Expression, 0)
		if !(p.isType(models.TokenTypeRParen) && p.isMySQLFamily() && !rowForm) {
			for {
				// Parse value using parseExpression to support all expression types
				// including function calls like NOW(), UUID(), etc.
				expr, err := p.parseDMLValue()
				if err != nil {
					return nil, false, goerrors.InvalidSyntaxError(
						fmt.Sprintf("failed to parse value at position %d in VALUES row %d: %v", len(row)+1, len(values)+1, err),
						p.currentLocation(),
						"",
					).WithCause(err)
				}
				row = append(row, expr)

				// Check if there are more values in this row
				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance() // Consume comma
				if p.duckDB() && p.isType(models.TokenTypeRParen) {
					break
				}
			}
		}

		if !p.isType(models.TokenTypeRParen) {
			return nil, false, p.expectedError(")")
		}
		p.advance() // Consume )

		values = append(values, row)

		// Check if there are more rows (comma after closing paren)
		if !p.isType(models.TokenTypeComma) {
			return values, rowForm, nil
		}
		commaLoc := p.currentLocation()
		p.advance() // Consume comma between rows
		// ClickHouse skips an optional comma after every row, so
		// "VALUES (1)," is valid there (checked on a live server).
		if (p.dialect == string(keywords.DialectClickHouse) || p.duckDB()) &&
			p.isAnyType(models.TokenTypeSemicolon, models.TokenTypeEOF) {
			return values, rowForm, nil
		}
		if !p.isType(models.TokenTypeLParen) &&
			!(allowRow && p.isTokenMatch("ROW") && p.peekToken().Token.Type == models.TokenTypeLParen) {
			return nil, false, goerrors.ExpectedTokenError(
				"a row after ',' in VALUES", p.currentToken.Token.Type.String(), commaLoc, "")
		}
	}
}

// parseInsertSetList parses the MySQL "col = expr, ..." list of INSERT/REPLACE
// ... SET; the current token is the first column.
func (p *Parser) parseInsertSetList() ([]ast.Expression, []ast.Expression, error) {
	var columns []ast.Expression
	row := make([]ast.Expression, 0)
	for {
		if !p.isWordToken() {
			return nil, nil, p.expectedError("column name")
		}
		columns = append(columns, p.currentColumnIdent())
		p.advance()
		if !p.isType(models.TokenTypeEq) {
			return nil, nil, p.expectedError("=")
		}
		p.advance() // Consume =
		expr, err := p.parseDMLValue()
		if err != nil {
			return nil, nil, err
		}
		row = append(row, expr)
		if !p.isType(models.TokenTypeComma) {
			return columns, row, nil
		}
		p.advance() // Consume comma
	}
}

// parseInsertRowAlias parses the MySQL row alias "AS name [(cols)]"; the
// current token must be AS.
func (p *Parser) parseInsertRowAlias(stmt *ast.InsertStatement) error {
	p.advance() // Consume AS
	if !p.isWordToken() {
		return p.expectedError("row alias after AS")
	}
	stmt.EnsureExtras().RowAlias = p.currentToken.Token.Value
	p.advance()
	if !p.isType(models.TokenTypeLParen) {
		return nil
	}
	p.advance() // Consume (
	for {
		if !p.isWordToken() {
			return p.expectedError("column alias")
		}
		x := stmt.EnsureExtras()
		x.RowAliasColumns = append(x.RowAliasColumns, p.currentToken.Token.Value)
		p.advance()
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume ,
	}
	if !p.isType(models.TokenTypeRParen) {
		return p.expectedError(")")
	}
	p.advance() // Consume )
	return nil
}

// isInsertQueryParenStart reports whether the current '(' opens a
// parenthesized query source - INSERT INTO t [(cols)] (SELECT ...) - rather
// than a column list. A column list never starts with SELECT, WITH or '('.
func (p *Parser) isInsertQueryParenStart() bool {
	if !p.isType(models.TokenTypeLParen) {
		return false
	}
	t := p.peekToken().Token.Type
	return t == models.TokenTypeLParen || p.isSubqueryStartType(t) || p.duckDB() && p.isQueryStartAt(1)
}

// parseInsertSourceQuery parses the query source of INSERT ... SELECT,
// optionally wrapped in parentheses. RETURNING is not accepted as an implicit
// alias inside the source, so INSERT ... SELECT ... FROM s RETURNING id keeps
// its RETURNING clause (#610).
func (p *Parser) parseInsertSourceQuery() (ast.Statement, error) {
	open := 0
	for p.isType(models.TokenTypeLParen) {
		p.advance() // Consume (
		open++
	}
	parens := open
	prev := p.dmlReturning
	p.dmlReturning = true
	stmt, err := p.parseQuerySource()
	p.dmlReturning = prev
	if err != nil {
		return nil, err
	}
	for ; open > 0; open-- {
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )
	}
	if parens > 0 && p.hasStatementSettings() {
		return nil, p.expectedError("end of parenthesized INSERT source")
	}
	p.recordQueryParens(stmt, parens)
	return stmt, nil
}

// parseOnConflictClause parses the ON CONFLICT clause (PostgreSQL / SQLite UPSERT)
// Syntax: ON CONFLICT [(target, ...) [WHERE pred] | ON CONSTRAINT name]
// DO NOTHING | DO UPDATE SET ... [WHERE ...]. A target is a column or an
// index expression such as lower(email).
func (p *Parser) parseOnConflictClause() (*ast.OnConflict, error) {
	onConflict := &ast.OnConflict{}

	// Parse optional conflict target: (column_list) or ON CONSTRAINT constraint_name
	if p.isType(models.TokenTypeLParen) {
		p.advance() // Consume (
		var targets []ast.Expression

		for {
			var target ast.Expression
			if p.isWordToken() && !p.isType(models.TokenTypeDefault) {
				switch p.peekToken().Token.Type {
				case models.TokenTypeComma, models.TokenTypeRParen:
					// A plain column name (which may be a keyword: key, value).
					target = p.currentColumnIdent()
					p.advance()
				}
			}
			if target == nil {
				expr, err := p.parseExpression()
				if err != nil {
					return nil, goerrors.InvalidSyntaxError(
						fmt.Sprintf("failed to parse ON CONFLICT target: %v", err),
						p.currentLocation(),
						"",
					).WithCause(err)
				}
				target = expr
			}
			targets = append(targets, target)

			if !p.isType(models.TokenTypeComma) {
				break
			}
			p.advance() // Consume comma
		}

		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )
		onConflict.Target = targets

		// Partial-index predicate: ON CONFLICT (a) WHERE b > 0 DO ...
		if p.isType(models.TokenTypeWhere) {
			p.advance() // Consume WHERE
			where, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			onConflict.TargetWhere = where
		}
	} else if p.isType(models.TokenTypeOn) && equalsUpper(p.peekToken().Token.Value, "CONSTRAINT") {
		// ON CONSTRAINT constraint_name
		p.advance() // Consume ON
		p.advance() // Consume CONSTRAINT
		if !p.isIdentifier() {
			return nil, p.expectedError("constraint name")
		}
		onConflict.Constraint = p.currentToken.Token.Value
		p.advance()
	}

	// Parse DO keyword
	if !p.isTokenMatch("DO") {
		return nil, p.expectedError("DO")
	}
	p.advance() // Consume DO

	// Parse action: NOTHING or UPDATE
	if p.isTokenMatch("NOTHING") {
		onConflict.Action = ast.OnConflictAction{DoNothing: true}
		p.advance() // Consume NOTHING
	} else if p.isType(models.TokenTypeUpdate) {
		p.advance() // Consume UPDATE

		// Parse SET keyword
		if !p.isType(models.TokenTypeSet) {
			return nil, p.expectedError("SET")
		}
		p.advance() // Consume SET

		updates, err := p.parseAssignments("ON CONFLICT UPDATE")
		if err != nil {
			return nil, err
		}
		onConflict.Action.DoUpdate = updates

		// Parse optional WHERE clause
		if p.isType(models.TokenTypeWhere) {
			p.advance() // Consume WHERE
			where, err := p.parseExpression()
			if err != nil {
				return nil, goerrors.InvalidSyntaxError(
					fmt.Sprintf("failed to parse ON CONFLICT WHERE clause: %v", err),
					p.currentLocation(),
					"",
				).WithCause(err)
			}
			onConflict.Action.Where = where
		}
	} else {
		return nil, p.expectedError("NOTHING or UPDATE")
	}

	return onConflict, nil
}

// parseOnDuplicateKeyUpdateClause parses the assignments in ON DUPLICATE KEY UPDATE
func (p *Parser) parseOnDuplicateKeyUpdateClause() (*ast.UpsertClause, error) {
	prev := p.insertClause
	p.insertClause = insertClauseOnDuplicate
	updates, err := p.parseAssignments("ON DUPLICATE KEY UPDATE")
	p.insertClause = prev
	if err != nil {
		return nil, err
	}
	return &ast.UpsertClause{Updates: updates}, nil
}

// parseLogErrors parses Oracle's LOG ERRORS [INTO [schema.]table] [(tag)]
// [REJECT LIMIT {n | UNLIMITED}]; the current token is LOG.
func (p *Parser) parseLogErrors() (*ast.LogErrorsClause, error) {
	l := &ast.LogErrorsClause{}
	p.advance() // Consume LOG
	p.advance() // Consume ERRORS
	if p.isType(models.TokenTypeInto) {
		p.advance() // Consume INTO
		from, noted := p.currentPos, p.hasLostDelimiter
		name, quote, err := p.parseQualifiedNameQuoted()
		if err != nil {
			return nil, err
		}
		l.Into, l.IntoQuote = name, quote
		if p.hasLostDelimiter != noted {
			l.SetIntoDots(p.recoverNameDots(from))
		}
	}
	if p.isType(models.TokenTypeLParen) {
		p.advance() // Consume (
		tag, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(") after the LOG ERRORS tag")
		}
		p.advance() // Consume )
		l.Tag = tag
	}
	if p.isUnquotedWord("REJECT") && p.peekValueIs(1, "LIMIT") {
		p.advance() // Consume REJECT
		p.advance() // Consume LIMIT
		switch {
		case p.isUnquotedWord("UNLIMITED"):
			l.RejectLimit = "UNLIMITED"
		case p.isType(models.TokenTypeNumber) && ast.LogErrorsRejectLimitText(p.currentToken.Token.Value) != "":
			l.RejectLimit = p.currentToken.Token.Value
		default:
			return nil, p.expectedError("integer or UNLIMITED after REJECT LIMIT")
		}
		p.advance()
	}
	return l, nil
}

// tableQuoteOf returns the delimiter of stmt's target name, or 0.
func tableQuoteOf(stmt *ast.InsertStatement) ast.NameQuote {
	if stmt.Extras == nil {
		return 0
	}
	return stmt.Extras.TableNameQuote
}

// isInsertOverriding reports whether the current token starts the
// OVERRIDING {SYSTEM | USER} VALUE clause, so the Oracle bare target alias
// does not take OVERRIDING as the alias name (v1.18 parsed the clause in
// every dialect).
func (p *Parser) isInsertOverriding() bool {
	return p.isTokenMatch("OVERRIDING") && (p.peekValueIs(1, "SYSTEM") || p.peekValueIs(1, "USER"))
}
