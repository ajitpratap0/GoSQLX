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

// Package parser - ddl_view.go
// CREATE VIEW and CREATE MATERIALIZED VIEW parsing (including REFRESH).

package parser

import (
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// parseCreateView parses CREATE [OR REPLACE] [TEMPORARY] VIEW statement
func (p *Parser) parseCreateView(orReplace, temporary, duality bool) (*ast.CreateViewStatement, error) {
	stmt := &ast.CreateViewStatement{
		OrReplace: orReplace,
		Temporary: temporary,
	}

	// Check for IF NOT EXISTS
	if p.isType(models.TokenTypeIf) {
		p.advance() // Consume IF
		if !p.isType(models.TokenTypeNot) {
			return nil, p.expectedError("NOT after IF")
		}
		p.advance() // Consume NOT
		if !p.isType(models.TokenTypeExists) {
			return nil, p.expectedError("EXISTS after NOT")
		}
		p.advance() // Consume EXISTS
		stmt.IfNotExists = true
	}

	// Parse view name (supports schema.view qualification and double-quoted identifiers)
	from, noted := p.currentPos, p.hasLostDelimiter
	viewName, viewQuote, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return nil, p.qualifiedNameError(err, "view name")
	}
	stmt.Name = viewName
	stmt.NameQuote = viewQuote
	if p.hasLostDelimiter != noted {
		stmt.SetNameDots(p.recoverNameDots(from))
	}
	if stmt.OnCluster, err = p.parseOnCluster(); err != nil {
		return nil, err
	}

	// Parse optional column list
	if p.isType(models.TokenTypeLParen) {
		p.advance() // Consume (
		for {
			if !p.isIdentifier() {
				return nil, p.expectedError("column name")
			}
			stmt.ColumnQuotes = nameQuoteList(stmt.ColumnQuotes, len(stmt.Columns), p.currentNameQuote())
			stmt.Columns = append(stmt.Columns, p.currentToken.Token.Value)
			p.advance()
			if p.IsSnowflake() {
				if err := p.snowflakeViewColumn(stmt); err != nil {
					return nil, err
				}
			}
			if p.IsBigQuery() && p.isUnquotedWord("OPTIONS") {
				if err := p.parseBigQueryViewColumnOptions(stmt); err != nil {
					return nil, err
				}
			}

			if p.isType(models.TokenTypeComma) {
				p.advance() // Consume comma
				continue
			}
			break
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )
	}

	// SQL Server: WITH SCHEMABINDING, ENCRYPTION, VIEW_METADATA
	if stmt.Attributes, err = p.parseViewAttributes(); err != nil {
		return nil, err
	}
	if p.IsPostgreSQL() && p.isWord("WITH") {
		if stmt.Options, err = p.parseTableOptions(postgresViewOptions, stmt.Options); err != nil {
			return nil, err
		}
	}
	// Snowflake: COMMENT = '...', COPY GRANTS, CHANGE_TRACKING = ...
	if p.alterDialect(dialectSnowflake) {
		if stmt.Options, err = p.parseTableOptions(viewOptionSpecs, stmt.Options); err != nil {
			return nil, err
		}
	}
	if p.IsSnowflake() {
		if stmt.RowAccess, err = p.snowflakeRowAccess(); err != nil {
			return nil, err
		}
		if stmt.Tags, err = p.snowflakeObjectTags(); err != nil {
			return nil, err
		}
		if stmt.RowAccess != nil || stmt.Tags != nil {
			if stmt.Options, err = p.parseTableOptions(viewOptionSpecs, stmt.Options); err != nil {
				return nil, err
			}
		}
	}
	// BigQuery: OPTIONS (name = value, ...)
	if p.IsBigQuery() {
		if stmt.Options, err = p.parseTableOptions(bigQueryOptionSpecs, stmt.Options); err != nil {
			return nil, err
		}
	}

	if p.isType(models.TokenTypeWith) && p.dialectTyped == dialect.DuckDB {
		if err := p.duckDBViewOptions(stmt); err != nil {
			return nil, err
		}
	}

	// Expect AS
	if !p.isType(models.TokenTypeAs) {
		return nil, p.expectedError("AS")
	}
	p.advance() // Consume AS

	// Parse the query (SELECT, WITH ... SELECT, a parenthesized query or,
	// in PostgreSQL, MariaDB and SQLite, VALUES)
	isValues := p.isType(models.TokenTypeValues) &&
		p.alterDialect(dialectPostgres, dialectMariaDB, dialectSQLite)
	if !p.isQueryStart() && !isValues {
		return nil, p.expectedError("SELECT")
	}
	query, err := p.parseQueryExpression("SELECT")
	if err != nil {
		if isValues {
			// The VALUES error carries its own position; wrapping it
			// would replace the position with line 0, column 0.
			return nil, err
		}
		return nil, goerrors.WrapError(
			goerrors.ErrCodeInvalidSyntax,
			"error parsing view query",
			locationOf(err, p.currentLocation()),
			"", // SQL not available in current parser implementation
			err,
		)
	}
	stmt.Query = query
	if p.hasClickHouseSettingsOrFormat() {
		if err := p.parseClickHouseViewSettings(&stmt.ViewExtras); err != nil {
			return nil, err
		}
	}
	if duality {
		stmt.Duality = true
		return stmt, p.parseDualityActions(stmt)
	}

	// Oracle: WITH READ ONLY [CONSTRAINT name]
	if p.isType(models.TokenTypeWith) && p.wordAt(1) == "READ" && p.wordAt(2) == "ONLY" {
		p.advance()
		p.advance()
		p.advance()
		stmt.ReadOnly = true
		if err := p.parseViewConstraintName(stmt); err != nil {
			return nil, err
		}
	}

	// Redshift: WITH NO SCHEMA BINDING
	if p.isType(models.TokenTypeWith) && p.wordAt(1) == "NO" && p.wordAt(2) == "SCHEMA" && p.wordAt(3) == "BINDING" &&
		p.alterDialect(dialectRedshift) {
		for range 4 {
			p.advance()
		}
		stmt.NoSchemaBinding = true
		return stmt, nil
	}

	// WITH [CASCADED | LOCAL] CHECK OPTION [CONSTRAINT name]
	if p.isType(models.TokenTypeWith) {
		p.advance() // Consume WITH
		scope := ""
		if p.isTokenMatch("CASCADED") || p.isTokenMatch("LOCAL") {
			scope = strings.ToUpper(p.currentToken.Token.Value) + " "
			p.advance()
		}
		if !p.matchType(models.TokenTypeCheck) {
			return nil, p.expectedError("CHECK OPTION after WITH")
		}
		if !p.isTokenMatch("OPTION") {
			return nil, p.expectedError("OPTION after CHECK")
		}
		p.advance() // Consume OPTION
		stmt.WithOption = scope + "CHECK OPTION"
		if scope == "" {
			if err := p.parseViewConstraintName(stmt); err != nil {
				return nil, err
			}
		}
	}

	return stmt, nil
}

// viewOptionSpecs are the view properties written before AS (Snowflake).
var viewOptionSpecs = []optionSpec{
	{[]string{"COMMENT"}, optEqRequired},
	{[]string{"COPY", "GRANTS"}, optFlag},
	{[]string{"CHANGE_TRACKING"}, optEqRequired},
}

// mvOptionSpecs are the materialized-view properties written before AS
// (Snowflake); a materialized view also takes CLUSTER BY.
var mvOptionSpecs = append([]optionSpec{
	{[]string{"CLUSTER", "BY"}, optArgs},
}, viewOptionSpecs...)

// redshiftMVOptionSpecs are the Redshift materialized-view attributes written
// before AS: BACKUP, the distribution and sort keys, and AUTO REFRESH.
var redshiftMVOptionSpecs = []optionSpec{
	{[]string{"AUTO", "REFRESH"}, optSpaced},
	{[]string{"BACKUP"}, optSpaced},
	{[]string{"DISTSTYLE"}, optSpaced},
	{[]string{"DISTKEY"}, optParen},
	{[]string{"COMPOUND", "SORTKEY"}, optParen},
	{[]string{"INTERLEAVED", "SORTKEY"}, optParen},
	{[]string{"SORTKEY"}, optParen},
}

// parseViewAttributes parses the SQL Server view attributes after the column
// list: WITH SCHEMABINDING | ENCRYPTION | VIEW_METADATA [, ...]. It returns
// nil without consuming anything when WITH does not start such a list.
func (p *Parser) parseViewAttributes() ([]string, error) {
	if !p.isType(models.TokenTypeWith) || ast.ViewAttributeText(p.wordAt(1)) == "" ||
		!p.alterDialect(dialectSQLServer) {
		return nil, nil
	}
	p.advance() // WITH
	var attrs []string
	for {
		w := ast.ViewAttributeText(p.wordAt(0))
		if w == "" {
			return nil, p.expectedError("SCHEMABINDING, ENCRYPTION or VIEW_METADATA")
		}
		attrs = append(attrs, w)
		p.advance()
		if !p.isType(models.TokenTypeComma) {
			return attrs, nil
		}
		p.advance()
	}
}

// parseViewConstraintName parses the optional CONSTRAINT name that follows
// WITH READ ONLY and WITH CHECK OPTION (Oracle).
func (p *Parser) parseViewConstraintName(stmt *ast.CreateViewStatement) error {
	if !p.isType(models.TokenTypeConstraint) || !p.alterDialect(dialectOracle) {
		return nil
	}
	p.advance() // CONSTRAINT
	if !p.isIdentifier() && p.wordAt(0) == "" {
		return p.expectedError("constraint name")
	}
	stmt.ConstraintName = p.currentToken.Token.Value
	stmt.ConstraintQuote = p.currentNameQuote()
	p.advance()
	return nil
}

// parseCreateMaterializedView parses CREATE MATERIALIZED VIEW statement
func (p *Parser) parseCreateMaterializedView() (*ast.CreateMaterializedViewStatement, error) {
	stmt := &ast.CreateMaterializedViewStatement{}

	// Check for IF NOT EXISTS
	if p.isType(models.TokenTypeIf) {
		p.advance() // Consume IF
		if !p.isType(models.TokenTypeNot) {
			return nil, p.expectedError("NOT after IF")
		}
		p.advance() // Consume NOT
		if !p.isType(models.TokenTypeExists) {
			return nil, p.expectedError("EXISTS after NOT")
		}
		p.advance() // Consume EXISTS
		stmt.IfNotExists = true
	}

	// Parse view name (supports schema.view qualification and double-quoted identifiers)
	from, noted := p.currentPos, p.hasLostDelimiter
	matViewName, matViewQuote, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return nil, p.qualifiedNameError(err, "materialized view name")
	}
	stmt.Name = matViewName
	stmt.NameQuote = matViewQuote
	if p.hasLostDelimiter != noted {
		stmt.SetNameDots(p.recoverNameDots(from))
	}
	if stmt.OnCluster, err = p.parseOnCluster(); err != nil {
		return nil, err
	}
	clickhouse := p.dialect == string(keywords.DialectClickHouse)

	if clickhouse && p.isUnquotedWord("REFRESH") {
		if stmt.RefreshEvery, err = p.parseClickHouseRefresh(); err != nil {
			return nil, err
		}
	}
	// ClickHouse: optional TO <table> before the column list / ENGINE / AS
	if clickhouse && p.isType(models.TokenTypeTo) {
		p.advance() // Consume TO
		from, noted := p.currentPos, p.hasLostDelimiter
		toName, toQuote, toErr := p.parseQualifiedNameQuoted()
		if toErr != nil {
			return nil, p.qualifiedNameError(toErr, "target table after TO")
		}
		stmt.To = toName
		stmt.ToQuote = toQuote
		if p.hasLostDelimiter != noted {
			stmt.SetToDots(p.recoverNameDots(from))
		}
	}

	p.parseCoverageViewCopyGrants(stmt)

	// Parse optional column list: names, or ClickHouse typed columns
	if p.isType(models.TokenTypeLParen) {
		if clickhouse && p.wordAt(1) != "" && p.tokenAt(2).Token.Type != models.TokenTypeComma &&
			p.tokenAt(2).Token.Type != models.TokenTypeRParen {
			p.advance() // Consume (
			for {
				col, err := p.parseColumnDef()
				if err != nil {
					return nil, err
				}
				stmt.ColumnDefs = append(stmt.ColumnDefs, *col)
				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance()
			}
		} else {
			p.advance() // Consume (
			for {
				if !p.isIdentifier() {
					return nil, p.expectedError("column name")
				}
				stmt.ColumnQuotes = nameQuoteList(stmt.ColumnQuotes, len(stmt.Columns), p.currentNameQuote())
				stmt.Columns = append(stmt.Columns, p.currentToken.Token.Value)
				p.advance()

				if p.isType(models.TokenTypeComma) {
					p.advance() // Consume comma
					continue
				}
				break
			}
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )
	}

	if (p.isType(models.TokenTypeUsing) || p.isType(models.TokenTypeWith)) && p.IsPostgreSQL() {
		if err := p.postgresMaterializedViewOptions(stmt); err != nil {
			return nil, err
		}
	}

	// Parse optional TABLESPACE
	if p.isTokenMatch("TABLESPACE") {
		p.advance() // Consume TABLESPACE
		if !p.isIdentifier() {
			return nil, p.expectedError("tablespace name")
		}
		stmt.Tablespace = p.currentToken.Token.Value
		p.advance()
	}

	// Snowflake: COMMENT = '...', COPY GRANTS, CLUSTER BY (...)
	if !clickhouse && p.alterDialect(dialectSnowflake) {
		if stmt.Options, err = p.parseTableOptions(mvOptionSpecs, stmt.Options); err != nil {
			return nil, err
		}
	}
	if p.IsBigQuery() {
		if err = p.parseBigQueryViewLayout(stmt); err != nil {
			return nil, err
		}
		if stmt.Options, err = p.parseTableOptions(bigQueryOptionSpecs, stmt.Options); err != nil {
			return nil, err
		}
	}
	if p.dialectTyped == dialect.Redshift {
		if stmt.Options, err = p.parseTableOptions(redshiftMVOptionSpecs, stmt.Options); err != nil {
			return nil, err
		}
	}

	// ClickHouse: ENGINE = ... with its trailing clauses, and POPULATE
	if clickhouse {
		if stmt.EngineOptions, err = p.parseTableOptions(mvEngineOptionSpecs, stmt.EngineOptions); err != nil {
			return nil, err
		}
		if p.isEngineClauseStart() {
			stmt.Engine = &ast.TableEngineClauses{}
			if err := p.parseEngineClauses(stmt.Engine); err != nil {
				return nil, err
			}
		}
		if p.wordAt(0) == "POPULATE" {
			p.advance()
			stmt.Populate = true
		}
	}

	// Oracle: BUILD IMMEDIATE | DEFERRED, REFRESH ..., ENABLE QUERY REWRITE
	if !clickhouse && (p.wordAt(0) == "BUILD" || p.wordAt(0) == "REFRESH" ||
		p.wordAt(0) == "NEVER" || p.wordAt(0) == "ENABLE" || p.wordAt(0) == "DISABLE") {
		var words []string
		for !p.isType(models.TokenTypeAs) {
			w := p.wordAt(0)
			if w == "" {
				return nil, p.expectedError("AS")
			}
			// REFRESH ... START WITH expr NEXT expr
			if p.alterDialect(dialectOracle) &&
				((w == "START" && p.wordAt(1) == "WITH" && stmt.RefreshStart == nil) ||
					(w == "NEXT" && stmt.RefreshNext == nil)) {
				p.advance()
				if w == "START" {
					p.advance()
				}
				e, err := p.parseExpression()
				if err != nil {
					return nil, err
				}
				if w == "START" {
					stmt.RefreshStart = e
				} else {
					stmt.RefreshNext = e
				}
				continue
			}
			words = append(words, w)
			p.advance()
		}
		stmt.Refresh = strings.Join(words, " ")
	}

	// Expect AS
	if !p.isType(models.TokenTypeAs) {
		return nil, p.expectedError("AS")
	}
	p.advance() // Consume AS

	// Parse the query (SELECT, WITH ... SELECT or a parenthesized query)
	if !p.isQueryStart() {
		return nil, p.expectedError("SELECT")
	}
	query, err := p.parseQueryExpression("SELECT")
	if err != nil {
		return nil, goerrors.WrapError(
			goerrors.ErrCodeInvalidSyntax,
			"error parsing materialized view query",
			locationOf(err, p.currentLocation()),
			"", // SQL not available in current parser implementation
			err,
		)
	}
	stmt.Query = query
	if p.hasClickHouseSettingsOrFormat() {
		if err := p.parseClickHouseViewSettings(&stmt.ViewExtras); err != nil {
			return nil, err
		}
	}

	// Parse optional WITH [NO] DATA
	// Note: DATA and NO may be tokenized as IDENT since they're common identifiers
	if p.isType(models.TokenTypeWith) {
		p.advance() // Consume WITH
		if p.isTokenMatch("NO") {
			p.advance() // Consume NO
			if !p.isTokenMatch("DATA") {
				return nil, p.expectedError("DATA after NO")
			}
			p.advance() // Consume DATA
			withData := false
			stmt.WithData = &withData
		} else if p.isTokenMatch("DATA") {
			p.advance() // Consume DATA
			withData := true
			stmt.WithData = &withData
		} else {
			return nil, p.expectedError("DATA or NO DATA after WITH")
		}
	}

	return stmt, nil
}

// mvEngineOptionSpecs are the storage options of a ClickHouse
// materialized view.
var mvEngineOptionSpecs = []optionSpec{
	{[]string{"ENGINE"}, optEqValue},
}

// parseRefreshStatement parses REFRESH MATERIALIZED VIEW statement
func (p *Parser) parseRefreshStatement() (*ast.RefreshMaterializedViewStatement, error) {
	// Expect MATERIALIZED
	if !p.isType(models.TokenTypeMaterialized) {
		return nil, p.expectedError("MATERIALIZED after REFRESH")
	}
	p.advance() // Consume MATERIALIZED

	// Expect VIEW
	if !p.isType(models.TokenTypeView) {
		return nil, p.expectedError("VIEW after MATERIALIZED")
	}
	p.advance() // Consume VIEW

	stmt := &ast.RefreshMaterializedViewStatement{}

	// Check for CONCURRENTLY
	if p.isTokenMatch("CONCURRENTLY") {
		stmt.Concurrently = true
		p.advance()
	}

	// Parse view name (supports schema.view qualification and double-quoted identifiers)
	from, noted := p.currentPos, p.hasLostDelimiter
	refreshViewName, refreshQuote, err := p.parseQualifiedNameOpts(false, false, false)
	if p.names == namesStable {
		refreshQuote = 0
	}
	if err != nil {
		return nil, p.qualifiedNameError(err, "materialized view name")
	}
	stmt.Name = refreshViewName
	stmt.NameQuote = refreshQuote
	if p.hasLostDelimiter != noted {
		stmt.SetNameDots(p.recoverNameDots(from))
	}

	if p.IsRedshift() && !stmt.Concurrently {
		stmt.DependencyMode = p.parseRefreshDependencyMode()
		if stmt.DependencyMode != ast.RefreshDefault {
			return stmt, nil
		}
	}

	// Parse optional WITH [NO] DATA
	// Note: DATA and NO may be tokenized as IDENT since they're common identifiers
	if p.isType(models.TokenTypeWith) {
		p.advance() // Consume WITH
		if p.isTokenMatch("NO") {
			p.advance() // Consume NO
			if !p.isTokenMatch("DATA") {
				return nil, p.expectedError("DATA after NO")
			}
			p.advance() // Consume DATA
			withData := false
			stmt.WithData = &withData
		} else if p.isTokenMatch("DATA") {
			p.advance() // Consume DATA
			withData := true
			stmt.WithData = &withData
		} else {
			return nil, p.expectedError("DATA or NO DATA after WITH")
		}
	}

	return stmt, nil
}
