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

// Package parser - select_subquery.go
// Derived table and JOIN table reference parsing (subqueries in FROM/JOIN clauses,
// table hints for SQL Server).

package parser

import (
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// parseFromTableReference parses a single table reference in a FROM clause,
// including derived tables (subqueries), LATERAL, and optional aliases.
func (p *Parser) parseFromTableReference() (ast.TableReference, error) {
	var tableRef ast.TableReference

	if p.duckDB() && p.isParenthesizedJoinStart() {
		return p.parseJoinGroup()
	}
	if p.duckDB() && p.isAliasPrefix() {
		return p.parseDuckDBPrefixedTable(p.parseFromTableReference)
	}

	// Check for LATERAL keyword (PostgreSQL)
	isLateral := false
	if p.isType(models.TokenTypeLateral) {
		isLateral = true
		p.advance() // Consume LATERAL
	}

	// Check for derived table (subquery in parentheses)
	if (p.IsRedshift() || p.scope == scopeFlowStep) && p.isWarehouseTable() {
		if err := p.parseWarehouseTable(&tableRef); err != nil {
			return tableRef, err
		}
	} else if p.isRowsFromStart() {
		ref, err := p.parseRowsFrom()
		if err != nil {
			return tableRef, err
		}
		tableRef = ref
		tableRef.Lateral = isLateral
	} else if p.isType(models.TokenTypeLParen) {
		p.advance() // Consume (

		// Check if this is a subquery (starts with SELECT, WITH, VALUES or
		// a nested parenthesized query)
		if !p.isDerivedTableQueryStart() {
			return tableRef, p.expectedError("SELECT in derived table")
		}

		// Parse the subquery: a full query expression (set operations,
		// WITH, nested parentheses)
		subquery, err := p.parseDerivedTableQuery()
		if err != nil {
			return tableRef, err
		}

		// Expect closing parenthesis
		if !p.isType(models.TokenTypeRParen) {
			return tableRef, p.expectedError(")")
		}
		p.advance() // Consume )

		tableRef = ast.TableReference{Lateral: isLateral}
		if err := p.setDerivedQuery(&tableRef, subquery); err != nil {
			return tableRef, err
		}
	} else if p.duckDB() && (p.isType(models.TokenTypeSingleQuotedString) || p.isType(models.TokenTypeString)) {
		// DuckDB reads a file: FROM 'data.parquet'.
		tableRef = ast.TableReference{Name: p.currentToken.Token.Value, Lateral: isLateral, Stage: true, Modifiers: &ast.TableModifiers{Dialect: &ast.DialectTable{File: true}}}
		p.advance() // Consume the file name
	} else if p.isSnowflakeStageStart() {
		if err := p.parseCoverageStageInto(&tableRef, isLateral); err != nil {
			return tableRef, err
		}
	} else if (p.duckDB() || p.IsSnowflake()) && p.isType(models.TokenTypeValues) &&
		p.peekToken().Token.Type == models.TokenTypeLParen {
		// Snowflake: FROM VALUES (1, 'a'), (2, 'b') AS v (id, name)
		values, err := p.parseValuesQuery()
		if err != nil {
			return tableRef, err
		}
		tableRef = ast.TableReference{Lateral: isLateral, Modifiers: &ast.TableModifiers{Values: values, ValuesBare: true}}
	} else if p.isClickHouseKeywordTableFunction() {
		// ClickHouse table function named by a keyword token: url(...),
		// merge(...), values(...), null(...).
		funcName := p.currentToken.Token.Value
		p.advance() // Consume the function name
		funcCall, ferr := p.parseTableFunctionArguments(funcName)
		if ferr != nil {
			return tableRef, ferr
		}
		tableRef = ast.TableReference{
			Name:      funcName,
			Lateral:   isLateral,
			TableFunc: funcCall,
		}
	} else {
		only := p.parseTableOnly()
		// Parse regular table name (supports schema.table qualification)
		from, noted := p.currentPos, p.hasLostDelimiter
		qualifiedName, nameQuote, err := p.parseTableNameQuoted()
		if err != nil {
			return tableRef, err
		}

		tableRef = ast.TableReference{
			Name:      qualifiedName,
			NameQuote: nameQuote,
			Lateral:   isLateral,
			Only:      only,
		}
		if p.hasLostDelimiter != noted {
			tableRef.SetNameDots(p.recoverNameDots(from))
		}
		p.parseOracleDBLink(&tableRef)

		// Function-call table reference (Snowflake FLATTEN, TABLE(...),
		// IDENTIFIER(...), PostgreSQL unnest(...), BigQuery UNNEST(...),
		// ClickHouse numbers(...), remote(...)).
		// If the parsed name is followed by '(' at FROM position, reparse
		// it as a function call. Gated to dialects that actually use this.
		if err := p.parseTableFunctionCall(&tableRef); err != nil {
			return tableRef, err
		}
	}

	// Nothing else belongs to the reference at a table-reference end.
	if p.atTableRefEnd() {
		return tableRef, nil
	}

	// Modifiers between the table and its alias: PARTITION (...), FOR
	// SYSTEM_TIME, Snowflake AT / BEFORE / CHANGES, SAMPLE / TABLESAMPLE,
	// Oracle flashback.
	if err := p.parseTableModifiersBeforeAlias(&tableRef); err != nil {
		return tableRef, err
	}

	if p.isType(models.TokenTypeAs) && p.IsPostgreSQL() && p.postgresAnonymousRecordAhead(&tableRef) {
		err := p.postgresAnonymousRecord(&tableRef)
		return tableRef, err
	}

	// Check for table alias (required for derived tables, optional for regular tables).
	// Guard: in MariaDB, CONNECT followed by BY is a hierarchical query clause, not an alias.
	// Similarly, START followed by WITH is a hierarchical query seed, not an alias.
	// Don't consume PIVOT/UNPIVOT as a table alias — they are contextual
	// keywords in SQL Server/Oracle and must reach the pivot-clause parser below.
	if (p.isTableAliasToken() || p.isType(models.TokenTypeAs)) && !p.isMariaDBClauseStart() && !p.isPivotKeyword() && !p.isUnpivotKeyword() && !p.isQualifyKeyword() && !p.isMinusSetOp() && !p.isSnowflakeTimeTravelStart() && !p.isSampleKeyword() && !p.isMatchRecognizeKeyword() && !p.isWindowClauseKeyword() && !p.isSettingsKeyword() && !p.isDMLReturningKeyword() && !p.isSelectExtClauseStart() && !p.isTableModifierAfterAliasStart() && !p.isTSQLStatementStart() {
		as := p.isType(models.TokenTypeAs)
		if as {
			p.advance() // Consume AS
			if !p.isTableAliasToken() || p.isReservedTopName() {
				return tableRef, p.expectedError("alias after AS")
			}
		}
		if p.isTableAliasToken() && !p.isReservedTopName() {
			tableRef.AliasAS = as && (p.tableAliasKeepsAS() || p.sqlServerRowset(&tableRef) || p.keepSharedTableAS() ||
				tableRef.Modifiers != nil && tableRef.Modifiers.UnpivotObject || tableRef.TableFunc != nil && p.keepJSONAlias(tableRef.TableFunc))
			tableRef.Alias = p.currentToken.Token.Value
			tableRef.AliasQuote = p.currentNameQuote()
			p.advance()
			if p.IsRedshift() {
				if err := p.redshiftAtAlias(&tableRef, as); err != nil {
					return tableRef, err
				}
			}
			if err := p.parseTableColumnAliases(&tableRef); err != nil {
				return tableRef, err
			}
		}
	}

	if p.atTableRefEnd() {
		return tableRef, nil
	}

	// Modifiers after the alias: TABLESAMPLE, FINAL, index hints, INDEXED
	// BY, SQL Server (NOLOCK).
	if err := p.parseTableModifiersAfterAlias(&tableRef); err != nil {
		return tableRef, err
	}

	// FOR SYSTEM_TIME after the alias (accepted for compatibility; MariaDB
	// and SQL Server write it before the alias).
	if tableRef.ForSystemTime == nil && p.isForSystemTimeStart() {
		p.advance() // Consume FOR
		sysTime, err := p.parseForSystemTimeClause()
		if err != nil {
			return tableRef, err
		}
		sysTime.AfterAlias = true
		tableRef.ForSystemTime = sysTime
	}

	// SQL Server table hints: WITH (NOLOCK), WITH (ROWLOCK, UPDLOCK), etc.
	if p.dialect == string(keywords.DialectSQLServer) && p.isType(models.TokenTypeWith) {
		if p.peekToken().Token.Type == models.TokenTypeLParen {
			hints, err := p.parseTableHints()
			if err != nil {
				return tableRef, err
			}
			tableRef.TableHints = hints
		}
	}

	// SQL Server / Oracle / Snowflake PIVOT or UNPIVOT clause
	if err := p.parsePivotSuffix(&tableRef); err != nil {
		return tableRef, err
	}

	// Snowflake / Oracle MATCH_RECOGNIZE clause
	if p.isMatchRecognizeKeyword() {
		mr, err := p.parseMatchRecognize()
		if err != nil {
			return tableRef, err
		}
		tableRef.MatchRecognize = mr
		// An alias already read for the table is the clause's source alias,
		// as for PIVOT: t x MATCH_RECOGNIZE (...) mr.
		mr.SourceAlias, tableRef.Alias = tableRef.Alias, ""
		mr.SourceAliasQuote, tableRef.AliasQuote = tableRef.AliasQuote, 0
		// Optional alias after MATCH_RECOGNIZE (...)
		if p.isType(models.TokenTypeAs) {
			p.advance()
		}
		if p.isIdentifier() {
			tableRef.Alias = p.currentToken.Token.Value
			tableRef.AliasQuote = p.currentNameQuote()
			p.advance()
		}
	}

	return tableRef, nil
}

// parseDerivedTableQuery parses the query of a derived table (the current
// token is SELECT, WITH or a nested "(") one recursion level deeper, so
// nested derived tables are bounded by MaxRecursionDepth. This path does not
// pass through parseExpression, which guards other nesting.
func (p *Parser) parseDerivedTableQuery() (ast.Statement, error) {
	// A derived table is a nested scope: the INSERT-source RETURNING stop
	// does not apply inside it (#610).
	prev := p.dmlReturning
	p.dmlReturning = false
	defer func() { p.dmlReturning = prev }()
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	return p.parseQueryExpression("SELECT in derived table")
}

// setDerivedQuery stores a derived-table query on ref: a single SELECT in
// Subquery, a set operation in SetSubquery.
func (p *Parser) setDerivedQuery(ref *ast.TableReference, q ast.Statement) error {
	switch s := q.(type) {
	case *ast.SelectStatement:
		ref.Subquery = s
	case *ast.SetOperation:
		ref.SetSubquery = s
	case *ast.Values:
		ref.EnsureModifiers().Values = s
	case *ast.PipeQuery:
		ref.EnsureModifiers().Dialect = &ast.DialectTable{Pipe: s}
	case *ast.TableQuery, *ast.ParenthesizedQuery:
		ref.EnsureModifiers().Dialect = &ast.DialectTable{Query: s}
	default:
		if !p.duckDB() && !(p.dialectTyped == dialect.ClickHouse && isClickHouseExplainQuery(s)) {
			return p.expectedError("SELECT statement in derived table")
		}
		// FROM (PIVOT t ON a), FROM (DESCRIBE t), FROM (SUMMARIZE t)
		ref.EnsureModifiers().Dialect = &ast.DialectTable{Query: s}
	}
	return nil
}

// parseJoinedTableRef parses the table reference on the right-hand side of a JOIN.
func (p *Parser) parseJoinedTableRef(joinType string) (ast.TableReference, error) {
	var ref ast.TableReference

	if p.duckDB() && p.isAliasPrefix() {
		return p.parseDuckDBPrefixedTable(func() (ast.TableReference, error) { return p.parseJoinedTableRef(joinType) })
	}

	// Optional LATERAL (PostgreSQL)
	isLateral := false
	if p.isType(models.TokenTypeLateral) {
		isLateral = true
		p.advance()
	}

	if p.isType(models.TokenTypeLBrace) && p.dialectTyped == dialect.SQLServer && p.peekValueIs(1, "OJ") && !isLateral {
		return p.nestedOuterJoin()
	}
	if !isLateral && p.isParenthesizedJoinStart() {
		// Parenthesized joined table as a join operand: a JOIN (b JOIN c ON
		// ...) ON ..., t1 LEFT JOIN (t2, t3) ON ...
		return p.parseJoinGroup()
	}

	if p.isRowsFromStart() {
		rows, err := p.parseRowsFrom()
		if err != nil {
			return ref, err
		}
		ref = rows
		ref.Lateral = isLateral
	} else if p.isType(models.TokenTypeLParen) {
		// Derived table (subquery)
		p.advance() // Consume (

		if !p.isDerivedTableQueryStart() {
			return ref, p.expectedError("SELECT in derived table")
		}

		subquery, err := p.parseDerivedTableQuery()
		if err != nil {
			return ref, err
		}

		if !p.isType(models.TokenTypeRParen) {
			return ref, p.expectedError(")")
		}
		p.advance() // Consume )

		ref = ast.TableReference{Lateral: isLateral}
		if err := p.setDerivedQuery(&ref, subquery); err != nil {
			return ref, err
		}
	} else if p.duckDB() && (p.isType(models.TokenTypeSingleQuotedString) || p.isType(models.TokenTypeString)) {
		ref = ast.TableReference{Name: p.currentToken.Token.Value, Lateral: isLateral, Stage: true, Modifiers: &ast.TableModifiers{Dialect: &ast.DialectTable{File: true}}}
		p.advance() // Consume the file name
	} else if p.isSnowflakeStageStart() {
		if err := p.parseCoverageStageInto(&ref, isLateral); err != nil {
			return ref, err
		}
	} else if p.duckDB() && p.isType(models.TokenTypeValues) && p.peekTypeAt(1) == models.TokenTypeLParen {
		values, err := p.parseValuesQuery()
		if err != nil {
			return ref, err
		}
		ref = ast.TableReference{Lateral: isLateral, Modifiers: &ast.TableModifiers{Values: values, ValuesBare: true}}
	} else {
		only := p.parseTableOnly()
		from, noted := p.currentPos, p.hasLostDelimiter
		joinedName, joinedQuote, err := p.parseTableNameQuoted()
		if isQualifiedNameTooLong(err) {
			return ref, err
		}
		if err != nil {
			return ref, goerrors.ExpectedTokenError(
				"table name after "+joinType+" JOIN",
				p.currentToken.Token.Type.String(),
				p.currentLocation(),
				"",
			)
		}
		ref = ast.TableReference{Name: joinedName, NameQuote: joinedQuote, Lateral: isLateral, Only: only}
		if p.hasLostDelimiter != noted {
			ref.SetNameDots(p.recoverNameDots(from))
		}
		p.parseOracleDBLink(&ref)
		if err := p.parseApplyFunctionCall(joinType, &ref); err != nil {
			return ref, err
		}
		if err := p.parseTableFunctionCall(&ref); err != nil {
			return ref, err
		}
	}

	// Nothing else belongs to the reference at a table-reference end.
	if p.atTableRefEnd() {
		return ref, nil
	}

	if err := p.parseTableModifiersBeforeAlias(&ref); err != nil {
		return ref, err
	}

	if p.isType(models.TokenTypeAs) && p.IsPostgreSQL() && p.postgresAnonymousRecordAhead(&ref) {
		err := p.postgresAnonymousRecord(&ref)
		return ref, err
	}

	// Optional alias.
	// Guard: in MariaDB, CONNECT followed by BY is a hierarchical query clause, not an alias.
	// Similarly, START followed by WITH is a hierarchical query seed, not an alias.
	// Don't consume PIVOT/UNPIVOT as a table alias — they are contextual
	// keywords in SQL Server/Oracle and must reach the pivot-clause parser below.
	if (p.isTableAliasToken() || p.isType(models.TokenTypeAs)) && !p.isMariaDBClauseStart() && !p.isPivotKeyword() && !p.isUnpivotKeyword() && !p.isQualifyKeyword() && !p.isMinusSetOp() && !p.isSnowflakeTimeTravelStart() && !p.isSampleKeyword() && !p.isMatchRecognizeKeyword() && !p.isWindowClauseKeyword() && !p.isSettingsKeyword() && !p.isDMLReturningKeyword() && !p.isSelectExtClauseStart() && !p.isTableModifierAfterAliasStart() && !p.isTSQLStatementStart() {
		as := p.isType(models.TokenTypeAs)
		if as {
			p.advance()
			if !p.isTableAliasToken() || p.isReservedTopName() {
				return ref, p.expectedError("alias after AS")
			}
		}
		if p.isTableAliasToken() && !p.isReservedTopName() {
			ref.AliasAS = as && (p.tableAliasKeepsAS() || p.bigQueryLeftUnnest(joinType, &ref) || p.sqlServerRowset(&ref) || p.keepSharedTableAS() || ref.TableFunc != nil && p.keepJSONAlias(ref.TableFunc))
			ref.Alias = p.currentToken.Token.Value
			ref.AliasQuote = p.currentNameQuote()
			p.advance()
			if err := p.parseTableColumnAliases(&ref); err != nil {
				return ref, err
			}
		}
	}

	if p.atTableRefEnd() {
		return ref, nil
	}

	// Modifiers after the alias: TABLESAMPLE, FINAL, index hints, INDEXED
	// BY, SQL Server (NOLOCK).
	if err := p.parseTableModifiersAfterAlias(&ref); err != nil {
		return ref, err
	}

	// FOR SYSTEM_TIME after the alias (accepted for compatibility; MariaDB
	// and SQL Server write it before the alias).
	if ref.ForSystemTime == nil && p.isForSystemTimeStart() {
		p.advance() // Consume FOR
		sysTime, err := p.parseForSystemTimeClause()
		if err != nil {
			return ref, err
		}
		sysTime.AfterAlias = true
		ref.ForSystemTime = sysTime
	}

	// SQL Server table hints
	if p.dialect == string(keywords.DialectSQLServer) && p.isType(models.TokenTypeWith) {
		if p.peekToken().Token.Type == models.TokenTypeLParen {
			hints, err := p.parseTableHints()
			if err != nil {
				return ref, err
			}
			ref.TableHints = hints
		}
	}

	// SQL Server / Oracle / Snowflake PIVOT or UNPIVOT clause
	if err := p.parsePivotSuffix(&ref); err != nil {
		return ref, err
	}

	return ref, nil
}

// parseTableFunctionCall keeps FROM and JOIN function-call references under
// the same dialect gate and preserves their arguments for AST consumers.
func (p *Parser) parseTableFunctionCall(ref *ast.TableReference) error {
	if !p.isType(models.TokenTypeLParen) {
		if p.isType(models.TokenTypePeriod) && p.dialectTyped == dialect.SQLServer {
			return p.parseSQLServerXMLNodes(ref)
		}
		return nil
	}
	if !p.acceptsTableFunctionCall() || p.isBareTableHintListStart() {
		return nil
	}
	if p.peekTypeAt(1) == models.TokenTypeColon && ref.NameQuote == 0 && p.IsSnowflake() && equalsUpper(ref.Name, "TABLE") {
		return p.parseCoverageTableBinding(ref)
	}
	if p.IsSnowflake() && ref.NameQuote == 0 && equalsUpper(ref.Name, "SEMANTIC_VIEW") {
		return p.snowflakeSemanticView(ref)
	}
	if p.dialectTyped == dialect.SQLServer && ref.NameQuote == 0 && equalsUpper(ref.Name, "PREDICT") && p.wordAt(1) == "MODEL" && p.peekTypeAt(2) == models.TokenTypeEq {
		return p.parseSQLServerPredict(ref)
	}
	if p.dialectTyped == dialect.Oracle && ref.NameQuote == 0 && len(ref.Name) == len("TABLE") &&
		(p.peekTypeAt(1) == models.TokenTypeSelect || p.peekTypeAt(1) == models.TokenTypeWith) && equalsUpper(ref.Name, "TABLE") {
		return p.parseCoverageOracleTableSubquery(ref)
	}
	call, err := p.parseTableFunctionArguments(ref.Name)
	if err != nil {
		return err
	}
	if err := p.checkBigQueryUnnest(call); err != nil {
		return err
	}
	call.NameQuote = ref.NameQuote
	call.SetNameDots(ref.NameDots())
	if ref.NameQuote == 0 && p.names != namesStable && ast.IsReservedNameWord(ref.Name) && !equalsUpper(ref.Name, "TABLE") {
		call.EnsureExtras().BareName = true // FROM list(1); TABLE(f()) is always written bare
	}
	ref.TableFunc = call
	// PostgreSQL: unnest(arr) WITH ORDINALITY. The other table-function
	// dialects have no such modifier (BigQuery spells it WITH OFFSET after
	// the alias), so it stays PostgreSQL-only.
	if p.pgOperators() && p.isType(models.TokenTypeWith) &&
		strings.EqualFold(p.peekToken().Token.Value, "ORDINALITY") {
		p.advance() // Consume WITH
		p.advance() // Consume ORDINALITY
		ref.WithOrdinality = true
	}
	if p.isType(models.TokenTypeWith) && p.dialectTyped == dialect.SQLServer {
		if err := p.parseSQLServerOpenRowsetSchema(ref); err != nil {
			return err
		}
	}
	return p.parseOpenXMLColumns(ref)
}

// parseTableHints parses SQL Server table hints: WITH (NOLOCK), WITH (ROWLOCK, UPDLOCK), etc.
// Called when current token is WITH and peek is LParen.
func (p *Parser) parseTableHints() ([]string, error) {
	p.advance() // Consume WITH
	p.advance() // Consume (

	var hints []string
	for {
		if p.isType(models.TokenTypeRParen) {
			break
		}
		// Only bare-word hints (NOLOCK, ROWLOCK, ...) are accepted. Quoted,
		// bracketed or string-literal tokens lose their delimiters in the
		// token value, and operators such as INDEX = ix do not fit the
		// []string representation, so rendering them back would not
		// reproduce the source (and could inject SQL).
		if !p.isBareTableHintToken() {
			return nil, p.expectedError("table hint inside WITH (...)")
		}
		hint := strings.ToUpper(p.currentToken.Token.Value)
		p.advance()
		if p.isAnyType(models.TokenTypeLParen, models.TokenTypeEq) {
			// INDEX(ix [, ix]), INDEX = ix, FORCESEEK(ix): stored as "INDEX(ix)".
			args, err := p.parseTableHintArgs()
			if err != nil {
				return nil, err
			}
			hint += args
		}
		hints = append(hints, hint)
		// Consume optional comma between hints
		if p.isType(models.TokenTypeComma) {
			p.advance()
		}
	}
	if len(hints) == 0 {
		return nil, p.expectedError("table hint inside WITH (...)")
	}
	p.advance() // Consume )
	return hints, nil
}

// isBareTableHintToken reports whether the current token is an unquoted
// identifier or keyword spelled [A-Za-z_][A-Za-z0-9_]*.
func (p *Parser) isBareTableHintToken() bool {
	tok := p.currentToken.Token
	if tok.Quote != 0 || (tok.Word != nil && tok.Word.QuoteStyle != 0) {
		return false
	}
	if p.isStringLiteral() || p.isType(models.TokenTypeDoubleQuotedString) {
		return false
	}
	v := tok.Value
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c == '_':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// parseJoinGroup parses a parenthesized joined table that is the operand of a
// JOIN, with the current token at "(":
//
//	a JOIN (b JOIN c ON b.id = c.b_id) ON a.id = b.a_id
//	t1 LEFT JOIN (t2, t3) ON t1.id = t2.id
//
// Unlike a group at the left-most position of a FROM clause, which
// parseParenthesizedJoin flattens, the group is kept whole: the ON condition
// after it may only see the group as a unit, and outer joins inside and
// outside it do not associate freely.
func (p *Parser) parseJoinGroup() (ast.TableReference, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > MaxRecursionDepth {
		return ast.TableReference{}, goerrors.RecursionDepthLimitError(
			int(p.depth), MaxRecursionDepth, p.currentLocation(), "")
	}

	p.advance() // Consume (
	first, joins, err := p.parseFromItem()
	if err != nil {
		return ast.TableReference{}, err
	}
	tables, joins, err := p.parseTableListAndJoins(&first, joins, nil, false)
	if err != nil {
		return ast.TableReference{}, err
	}
	if !p.isType(models.TokenTypeRParen) {
		return ast.TableReference{}, p.expectedError(") or JOIN")
	}
	p.advance() // Consume )

	if p.duckDB() && len(joins) > 0 && p.duckDBJoinAliasStart() {
		return p.parseDuckDBJoinAlias(tables, joins)
	}
	if p.IsPostgreSQL() && p.postgresJoinGroupAliasAhead() {
		return p.postgresJoinGroupAlias(tables, joins)
	}
	if p.isType(models.TokenTypeAs) || p.isTableAliasToken() && !p.isJoinKeyword() {
		return p.aliasedJoin(tables, joins)
	}
	return ast.TableReference{Modifiers: &ast.TableModifiers{
		Group: &ast.JoinGroup{Tables: tables, Joins: joins},
	}}, nil
}

// isSnowflakeStageStart reports whether the current tokens start a Snowflake
// stage reference in a FROM clause: @name (a PLACEHOLDER token), or @~ and
// @%table written without spaces (AT_SIGN then TILDE or MOD). It runs for
// every FROM item, so the dialect test stays inline and only Snowflake pays
// for the call to isSnowflakeStageStartAt.
func (p *Parser) isSnowflakeStageStart() bool {
	return p.dialectTyped == dialect.Snowflake && p.isSnowflakeStageStartAt()
}

// isSnowflakeStageStartAt is isSnowflakeStageStart past its dialect test.
func (p *Parser) isSnowflakeStageStartAt() bool {
	cur := p.currentToken
	switch cur.Token.Type {
	case models.TokenTypePlaceholder:
		return strings.HasPrefix(cur.Token.Value, "@")
	case models.TokenTypeAtSign:
		next := p.peekToken()
		if !tokensAdjacent(cur, next) {
			return false
		}
		switch next.Token.Type {
		case models.TokenTypeTilde:
			return true
		case models.TokenTypeMod:
			name := p.tokenAt(2)
			return tokensAdjacent(next, &name) && (name.Token.Type == models.TokenTypeIdentifier || name.Token.Quote == '"')
		}
	}
	return (cur.Token.Type == models.TokenTypeAtSign || cur.Token.Type == models.TokenTypeString || cur.Token.Type == models.TokenTypeSingleQuotedString) && p.coverageStageLocationAhead()
}

// parseSnowflakeStageName consumes the name part of a stage reference that
// isSnowflakeStageStart accepted and returns it as written (without the
// path): @stage, @db.schema.stage, @~ or @%table.
func (p *Parser) parseSnowflakeStageName() string {
	if p.isType(models.TokenTypeAtSign) {
		p.advance() // Consume @
		if p.isType(models.TokenTypeTilde) {
			p.advance() // Consume ~
			return "@~"
		}
		p.advance() // Consume %
		name := "@%" + p.currentToken.Token.Value
		p.advance()
		return name
	}
	name := p.currentToken.Token.Value
	p.advance()
	// A qualified stage name: @db.schema.stage.
	for p.isType(models.TokenTypePeriod) && tokensAdjacent(&p.tokens[p.currentPos-1], p.currentToken) {
		next := p.peekToken()
		if !tokensAdjacent(p.currentToken, next) || next.Token.Type != models.TokenTypeIdentifier {
			break
		}
		p.advance() // Consume .
		name += "." + p.currentToken.Token.Value
		p.advance()
	}
	return name
}
