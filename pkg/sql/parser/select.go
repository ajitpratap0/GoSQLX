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

// Package parser - select.go
// Core SELECT statement parsing.
// Related modules:
//   - select_clauses.go  - FROM, WHERE, GROUP BY, HAVING, ORDER BY, LIMIT, FETCH, FOR
//   - select_set_ops.go  - UNION, INTERSECT, EXCEPT
//   - select_subquery.go - derived tables, JOIN table references, table hints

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

// parseSelectStatement parses a SELECT statement.
// It delegates each clause to a focused helper method.
func (p *Parser) parseSelectStatement() (ast.Statement, error) {
	return p.parseSelectBody(nil)
}

// parseSelectBody is parseSelectStatement for a SELECT whose FROM clause may
// have been read before it: fromFirst is that clause (ClickHouse
// FROM t SELECT a), nil otherwise.
func (p *Parser) parseSelectBody(fromFirst *fromFirstClause) (ast.Statement, error) {
	// We've already consumed the SELECT token in matchType; remember where it
	// was so every SELECT (CTE bodies, set-operation branches, subqueries)
	// carries its own position, not just the statement's first one.
	var selectPos models.Location
	if p.currentPos > 0 && p.currentPos <= len(p.tokens) {
		selectPos = p.tokens[p.currentPos-1].Start
	}

	// BigQuery: SELECT WITH DIFFERENTIAL_PRIVACY OPTIONS (...).
	var privacy *bigQueryPrivacy
	if p.IsBigQuery() && p.isType(models.TokenTypeWith) && p.peekTypeAt(1) != models.TokenTypeLParen {
		var err error
		if privacy, err = p.parseBigQueryPrivacy(); err != nil {
			return nil, err
		}
	}
	// DISTINCT / ALL modifier
	isDistinct, distinctWord, distinctOnColumns, err := p.parseDistinctModifier()
	if err != nil {
		return nil, err
	}

	// MySQL / MariaDB select modifiers (SQL_CALC_FOUND_ROWS, STRAIGHT_JOIN, ...),
	// which may also precede DISTINCT.
	var selectModifiers []string
	if p.isMySQLFamily() {
		selectModifiers = p.parseSelectModifiers()
	}
	if len(selectModifiers) > 0 && !isDistinct && p.isType(models.TokenTypeDistinct) {
		if isDistinct, distinctWord, distinctOnColumns, err = p.parseDistinctModifier(); err != nil {
			return nil, err
		}
	}

	// Reject TOP in dialects that use LIMIT/OFFSET or ROWNUM/FETCH FIRST instead.
	// String comparison is used here because the lexer has no TokenTypeTOP constant;
	// TOP is emitted as an identifier literal (see parseTopClause comment).
	if p.isNonTopDialect() && p.isUnquotedWord("TOP") && !(p.dialectTyped == dialect.Oracle && p.sharedNamePosition()) {
		if p.dialect == string(keywords.DialectOracle) {
			return nil, goerrors.UnsupportedFeatureError(
				"TOP clause is not supported in Oracle; use ROWNUM or FETCH FIRST … ROWS ONLY instead",
				p.currentLocation(),
				"",
			)
		}
		return nil, goerrors.UnsupportedFeatureError(
			fmt.Sprintf("TOP clause is not supported in %s; use LIMIT/OFFSET instead", p.dialect),
			p.currentLocation(),
			"",
		)
	}

	// TOP is a clause only where Capabilities.SupportsTop is set (SQL Server,
	// Snowflake, Redshift, ClickHouse). Other dialects have already rejected
	// it above or treat it as an ordinary name.
	var topClause *ast.TopClause
	if p.Capabilities().SupportsTop {
		if topClause, err = p.parseTopClause(); err != nil {
			return nil, err
		}
	}

	// BigQuery SELECT [DISTINCT] AS STRUCT / AS VALUE.
	var selectAs ast.SelectShape
	if p.dialectTyped == dialect.BigQuery {
		selectAs = p.parseSelectShape()
	}

	// Column list
	// The list is collected on the scratch stack and moved into the statement's
	// own allocation at once, which also holds the single table reference of
	// the FROM clause. After that nothing is left on the stack, so no later
	// return has anything to unwind. FROM follows the list directly or after
	// INTO, so the table slot is reserved unless the list ends the statement.
	colBase := p.exprMark()
	emptyTargets := p.IsPostgreSQL() && p.postgresEmptyProjection(isDistinct)
	emptyAll := emptyTargets && p.currentPos > 0 && p.tokens[p.currentPos-1].Token.Type == models.TokenTypeAll
	if !emptyTargets {
		err = p.pushSelectColumns(p.dialectTyped == dialect.SQLServer)
	}
	if err != nil {
		p.exprDrop(colBase)
		return nil, err
	}
	bulkCollect := p.oracleBulkCollect()
	if bulkCollect {
		p.advance() // BULK
		p.advance() // COLLECT
	}
	selectStmt, fromBuf := newSelectStatement(p.exprScratch[colBase:], p.isType(models.TokenTypeFrom) || p.isType(models.TokenTypeInto))
	p.exprDrop(colBase)
	selectStmt.Pos = selectPos

	// SELECT ... INTO target (SQL Server, PostgreSQL, MySQL, Oracle PL/SQL)
	var into *ast.SelectInto
	if p.isType(models.TokenTypeInto) && p.supportsSelectInto() {
		if into, err = p.parseSelectInto(false); err != nil {
			return nil, err
		}
		if bulkCollect && into.Kind != ast.SelectIntoVariables {
			return nil, p.expectedError("variable target after BULK COLLECT INTO")
		}
		into.BulkCollect = bulkCollect
	}

	// FROM … JOIN clauses
	if fromFirst != nil && p.isType(models.TokenTypeFrom) {
		return nil, p.expectedError("one FROM clause")
	}
	var tableName string
	var tables []ast.TableReference
	var joins []ast.JoinClause
	if fromFirst != nil {
		tableName, tables, joins = fromFirst.tableName, fromFirst.tables, fromFirst.joins
	} else if emptyTargets && p.atSelectEnd() {
		// SELECT with no target list and no FROM
	} else if tableName, tables, joins, err = p.parseFromClause(fromBuf, false); err != nil {
		return nil, err
	}

	// Initialise the statement early so clause parsers can check dialect etc.
	selectStmt.Distinct = isDistinct
	if distinctWord != "" {
		selectStmt.EnsureExtras().DistinctWord = ast.DistinctSynonymOf(distinctWord)
	}
	selectStmt.DistinctOnColumns = distinctOnColumns
	selectStmt.Top = topClause
	selectStmt.From = tables
	selectStmt.Joins = joins
	selectStmt.TableName = tableName
	if privacy != nil {
		selectStmt.Privacy, selectStmt.Settings = privacy.mode, privacy.options
	}
	if len(selectModifiers) > 0 || into != nil || selectAs != ast.SelectAsNone {
		selectStmt.Extras = &ast.SelectExtras{SelectModifiers: selectModifiers, Into: into, SelectAs: selectAs}
	}
	if emptyAll {
		selectStmt.EnsureExtras().DistinctWord = ast.SelectAllRows
	}
	selectStmt.FromFirst = fromFirst != nil
	return p.parseSelectRest(selectStmt)
}

// parseSelectRest parses the clauses that follow the FROM clause of selectStmt.
func (p *Parser) parseSelectRest(selectStmt *ast.SelectStatement) (ast.Statement, error) {
	var err error
	tables, joins := selectStmt.From, selectStmt.Joins
	// The SAMPLE of a lone FROM table is the statement's SAMPLE clause.
	if len(tables) == 1 && len(joins) == 0 && tables[0].Modifiers != nil && tables[0].Modifiers.Sample != nil {
		selectStmt.Sample = tables[0].Modifiers.Sample
		tables[0].Modifiers.Sample = nil
	}
	// No further clause starts at the end of the statement.
	if p.atSelectEnd() {
		return selectStmt, nil
	}

	// ClickHouse ARRAY JOIN / LEFT ARRAY JOIN.
	// Migrated from p.dialect == "clickhouse" to Capabilities in Sprint 2.
	// SupportsArrayJoin is true only for ClickHouse in dialect.Capabilities,
	// preserving the exact previous behaviour.
	// Dialect options are fixed for a parse; read the capability value once
	// for the clauses below instead of copying the matrix for each gate.
	capabilities := p.Capabilities()
	if capabilities.SupportsArrayJoin {
		if err = p.parseSelectArrayJoins(selectStmt); err != nil {
			return nil, err
		}
	}

	// SAMPLE (ClickHouse-specific, specifies sampling rate/size; comes after FROM/FINAL)
	if p.dialect == string(keywords.DialectClickHouse) && selectStmt.Sample == nil && p.isTokenMatch("SAMPLE") {
		if selectStmt.Sample, err = p.parseSampleClause(); err != nil {
			return nil, err
		}
	}

	// PREWHERE (ClickHouse-specific, applied before WHERE for early data filtering).
	// Migrated from p.dialect == "clickhouse" to Capabilities in Sprint 2.
	// SupportsPrewhere is true only for ClickHouse in dialect.Capabilities,
	// preserving the exact previous behaviour.
	if capabilities.SupportsPrewhere {
		if selectStmt.PrewhereClause, err = p.parsePrewhereClause(); err != nil {
			return nil, err
		}
	}

	if p.duckDB() && p.isUsingSample() {
		if err = p.parseDuckDBUsingSample(selectStmt); err != nil {
			return nil, err
		}
	}

	// WHERE. Each standard clause parser returns nothing when its keyword is
	// absent; the keyword is tested here first to save the call.
	if p.isType(models.TokenTypeWhere) {
		if selectStmt.Where, err = p.parseWhereClause(); err != nil {
			return nil, err
		}
	}
	if p.atSelectEnd() {
		return selectStmt, nil
	}

	// START WITH / CONNECT BY come between WHERE and GROUP BY
	// (Oracle, Redshift).
	if p.isMariaDBClauseStart() {
		if err = p.parseHierarchicalClauses(selectStmt); err != nil {
			return nil, err
		}
	}

	// GROUP BY
	if p.isType(models.TokenTypeGroup) {
		if selectStmt.GroupBy, err = p.parseGroupByClause(selectStmt); err != nil {
			return nil, err
		}
	} else if p.isType(models.TokenTypeWith) && p.dialectTyped == dialect.ClickHouse {
		p.parseClickHouseStandaloneTotals(selectStmt)
	}

	// HAVING
	if p.isType(models.TokenTypeHaving) {
		if selectStmt.Having, err = p.parseHavingClause(); err != nil {
			return nil, err
		}
	}
	if p.atSelectEnd() {
		return selectStmt, nil
	}

	// QUALIFY: filters rows after window functions.
	// Appears between HAVING and ORDER BY. Tokenizes as identifier or
	// keyword depending on dialect tables; detect by value.
	// Gated by Capabilities.SupportsQualify.
	if p.duckDB() && p.isUnquotedWord("WINDOW") {
		// DuckDB reads WINDOW before QUALIFY.
		if err = p.parseWindowClause(selectStmt); err != nil {
			return nil, err
		}
		if p.isUnquotedWord("QUALIFY") {
			selectStmt.EnsureDuckDB().WindowFirst = true
		}
	}
	if capabilities.SupportsQualify && p.isUnquotedWord("QUALIFY") {
		if p.dialectTyped == dialect.Redshift && qualifiesBareTable(selectStmt) {
			return nil, p.redshiftQualifyNeedsAlias()
		}
		p.advance() // Consume QUALIFY
		qexpr, qerr := p.finishClickHouseExpressionAlias(p.parseExpression())
		if qerr != nil {
			return nil, qerr
		}
		selectStmt.Qualify = qexpr
	}

	// Oracle/MariaDB: START WITH / CONNECT BY written after GROUP BY and
	// HAVING is also read, and the Oracle MODEL clause.
	if p.isMariaDB() || p.IsOracle() {
		if selectStmt.ConnectBy == nil && selectStmt.StartWith == nil {
			if err = p.parseHierarchicalClauses(selectStmt); err != nil {
				return nil, err
			}
		}
		if err = p.parseModelTail(selectStmt); err != nil {
			return nil, err
		}
	}

	// SQL:2003 WINDOW clause: WINDOW w AS (spec), w2 AS (spec2), ...
	// Only the ASCII letters fold to those of WINDOW, so a word of another
	// length cannot match and skips the EqualFold call.
	if v := p.currentToken.Token.Value; len(v) == len("WINDOW") && p.isUnquotedWord("WINDOW") && !p.duckDB() {
		if err = p.parseWindowClause(selectStmt); err != nil {
			return nil, err
		}
	}

	// ORDER [SIBLINGS] BY
	if p.isOrderSiblingsBy() {
		p.advance() // ORDER
		p.advance() // SIBLINGS
		selectStmt.EnsureExtras().OrderSiblings = true
		if selectStmt.OrderBy, err = p.parseOrderByList(); err != nil {
			return nil, err
		}
	} else if p.isType(models.TokenTypeOrder) {
		if selectStmt.OrderBy, err = p.parseOrderByClause(); err != nil {
			return nil, err
		}
	}
	// ClickHouse ORDER BY ... WITH FILL INTERPOLATE [(col AS expr, ...)]
	if len(selectStmt.OrderBy) > 0 && p.dialect == string(keywords.DialectClickHouse) &&
		p.isUnquotedWord("INTERPOLATE") {
		interpolate, err := p.parseInterpolate()
		if err != nil {
			return nil, err
		}
		selectStmt.EnsureExtras().Interpolate = interpolate
	}

	// LIMIT / OFFSET (either order), ClickHouse LIMIT ... BY
	if p.isType(models.TokenTypeLimit) || p.isType(models.TokenTypeOffset) {
		if err = p.parseLimitOffsetInto(selectStmt); err != nil {
			return nil, err
		}
	}
	if p.duckDB() && p.isUsingSample() {
		if err = p.parseDuckDBUsingSample(selectStmt); err != nil {
			return nil, err
		}
	}
	// None of the trailing clauses below (FETCH, PROCEDURE, INTO, the
	// locking clauses, FOR JSON / OPTION / FORMAT) starts at the end.
	if p.atSelectEnd() {
		return selectStmt, nil
	}

	// FETCH FIRST / NEXT
	if p.isFetchClauseStart() {
		if selectStmt.Fetch, err = p.parseFetchClause(); err != nil {
			return nil, err
		}
	}

	// MySQL / MariaDB: PROCEDURE ANALYSE(...) after LIMIT.
	if p.isProcedureClauseStart() {
		if err = p.parseSelectProcedure(selectStmt); err != nil {
			return nil, err
		}
	}

	// MySQL: INTO after the FROM ... clauses
	if !hasSelectInto(selectStmt) && p.isType(models.TokenTypeInto) && (p.isMySQLFamily() || p.isClickHouseIntoOutfile()) {
		if err = p.parseTrailingSelectInto(selectStmt); err != nil {
			return nil, err
		}
	}

	// FOR UPDATE / SHARE / …, MySQL LOCK IN SHARE MODE
	if p.isType(models.TokenTypeFor) && !p.duckDB() && !p.isForOutputStart() {
		if selectStmt.For, err = p.parseForClause(); err != nil {
			return nil, err
		}
		// Further locking clauses: FOR SHARE OF t1 FOR UPDATE OF t2 (MySQL,
		// PostgreSQL). MariaDB, Oracle, SQL Server and SQLite allow one.
		for last := selectStmt.For; p.isType(models.TokenTypeFor) && !p.isForOutputStart() && p.supportsLockingClauseList(); last = last.Next {
			if last.Next, err = p.parseForClause(); err != nil {
				return nil, err
			}
		}
	} else if p.isLockInShareMode() {
		if selectStmt.For, err = p.parseLockInShareMode(); err != nil {
			return nil, err
		}
	}

	// PostgreSQL accepts a limit clause after the locking clause
	// (SELECT ... ORDER BY x FOR UPDATE SKIP LOCKED LIMIT 10), while the
	// SQL-standard order limit-clause ... FOR UPDATE is parsed above. A
	// limit-clause token on both sides of the locking clause is invalid
	// in any combination (verified against libpg_query), and MySQL
	// forbids LIMIT after its LOCK IN SHARE MODE, so the trailing
	// sequence is parsed only when no limit clause was seen before, for
	// PostgreSQL plus the permissive generic dialect. LIMIT ALL is a
	// limit clause with no count (Limit stays nil, Extras.LimitAll set),
	// so it is checked separately.
	if selectStmt.For != nil && (p.dialect == "" ||
		p.dialect == string(keywords.DialectGeneric) || p.IsPostgreSQL()) &&
		selectStmt.Limit == nil && selectStmt.Offset == nil && selectStmt.Fetch == nil &&
		(selectStmt.Extras == nil || !selectStmt.Extras.LimitAll) {
		if err = p.parseLimitClausesAfterLocking(selectStmt); err != nil {
			return nil, err
		}
	}

	// MySQL 8: INTO after the locking clause
	if !hasSelectInto(selectStmt) && selectStmt.For != nil && p.isMySQLFamily() && p.isType(models.TokenTypeInto) {
		if err = p.parseTrailingSelectInto(selectStmt); err != nil {
			return nil, err
		}
	}

	// SQL Server FOR JSON / XML and OPTION (...), ClickHouse FORMAT
	if v := p.currentToken.Token.Value; p.isType(models.TokenTypeFor) ||
		(len(v) > 0 && (v[0] >= 0x80 || v[0]|0x20 == 'f' || v[0]|0x20 == 'o')) {
		if err = p.parseSelectTail(selectStmt); err != nil {
			return nil, err
		}
	}

	return selectStmt, nil
}

// parseHierarchicalClauses parses the START WITH ... CONNECT BY clauses of a
// hierarchical query into selectStmt. It is kept out of parseSelectStatement so the clauses the
// other dialects never reach do not grow its frame.
func (p *Parser) parseHierarchicalClauses(selectStmt *ast.SelectStatement) error {
	if strings.EqualFold(p.currentToken.Token.Value, "START") {
		p.advance() // Consume START
		if !strings.EqualFold(p.currentToken.Token.Value, "WITH") {
			return goerrors.ExpectedTokenError(
				"WITH after START",
				p.currentToken.Token.Value,
				p.currentLocation(),
				"",
			)
		}
		p.advance() // Consume WITH
		startExpr, startErr := p.parseExpression()
		if startErr != nil {
			return startErr
		}
		selectStmt.StartWith = startExpr
	}
	if strings.EqualFold(p.currentToken.Token.Value, "CONNECT") {
		connectPos := p.currentLocation() // position of CONNECT keyword
		p.advance()                       // Consume CONNECT
		if !strings.EqualFold(p.currentToken.Token.Value, "BY") {
			return goerrors.ExpectedTokenError(
				"BY after CONNECT",
				p.currentToken.Token.Value,
				p.currentLocation(),
				"",
			)
		}
		p.advance() // Consume BY
		cb := &ast.ConnectByClause{}
		cb.Pos = connectPos
		// Neither Snowflake nor Redshift accepts NOCYCLE.
		if !p.IsSnowflake() && p.dialectTyped != dialect.Redshift && strings.EqualFold(p.currentToken.Token.Value, "NOCYCLE") {
			cb.NoCycle = true
			p.advance() // Consume NOCYCLE
		}
		cond, condErr := p.parseConnectByCondition()
		if condErr != nil {
			return condErr
		}
		if cond == nil {
			return goerrors.InvalidSyntaxError(
				"expected condition after CONNECT BY",
				p.currentLocation(),
				"",
			)
		}
		cb.Condition = cond
		selectStmt.ConnectBy = cb

		// Oracle also accepts START WITH after CONNECT BY.
		if !p.IsSnowflake() && selectStmt.StartWith == nil && p.isMariaDBClauseStart() &&
			equalsUpper(p.currentToken.Token.Value, "START") {
			p.advance() // START
			p.advance() // WITH
			startExpr, startErr := p.parseExpression()
			if startErr != nil {
				return startErr
			}
			selectStmt.StartWith = startExpr
			cb.StartWithAfter = true
		}
	}
	if p.IsSnowflake() && selectStmt.ConnectBy == nil {
		return p.expectedError("CONNECT BY")
	}
	if p.dialectTyped == dialect.Redshift && selectStmt.ConnectBy != nil {
		return redshiftHierarchyRefusal(selectStmt)
	}
	return nil
}

// parseModelTail parses the Oracle MODEL clause.
func (p *Parser) parseModelTail(selectStmt *ast.SelectStatement) error {
	if p.isModelClauseStart() {
		model, err := p.parseModelClause()
		if err != nil {
			return err
		}
		selectStmt.EnsureExtras().Model = model
	}
	return nil
}

// parseWindowClause parses the SQL:2003 WINDOW clause into selectStmt:
// WINDOW w AS (spec), w2 AS (spec2), ... Named window definitions that can
// be referenced by OVER w. The current token is WINDOW.
func (p *Parser) parseWindowClause(selectStmt *ast.SelectStatement) error {
	p.advance() // Consume WINDOW
	for {
		if !p.isIdentifier() {
			return p.expectedError("window name after WINDOW")
		}
		winName := p.currentToken.Token.Value
		winQuote := p.currentNameQuote()
		p.advance()
		if !p.isType(models.TokenTypeAs) {
			return p.expectedError("AS after window name")
		}
		p.advance() // Consume AS
		winSpec, winErr := p.parseWindowSpec()
		if winErr != nil {
			return winErr
		}
		// The non-standard bare form WINDOW w AS w2 yields a spec whose Name
		// is w2; keep it as the base window instead of dropping it, so it
		// renders as the standard w AS (w2).
		if winSpec.Name != "" {
			winSpec.BaseWindow, winSpec.BaseWindowQuote = winSpec.Name, winSpec.NameQuote
		}
		winSpec.Name, winSpec.NameQuote = winName, winQuote
		selectStmt.Windows = append(selectStmt.Windows, *winSpec)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume comma
	}
	return nil
}

// atSelectEnd reports whether the current token ends the SELECT statement:
// end of input, ";" or the ")" of an enclosing subquery. None of the clauses
// that follow FROM starts with one, so parseSelectStatement stops probing for
// them there.
func (p *Parser) atSelectEnd() bool {
	t := p.currentToken.Token.Type
	return t == models.TokenTypeEOF || t == models.TokenTypeSemicolon || t == models.TokenTypeRParen
}

// selectListEndTypes holds the token types that may follow a comma that ends a
// SELECT list. None of them starts an expression.
var selectListEndTypes = newTokenTypeSet(
	models.TokenTypeFrom, models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeRParen,
	models.TokenTypePipeInput, models.TokenTypeWhere, models.TokenTypeGroup, models.TokenTypeHaving,
	models.TokenTypeOrder, models.TokenTypeLimit, models.TokenTypeUnion, models.TokenTypeExcept,
	models.TokenTypeIntersect,
)

// trailingSelectCommaAllowed reports whether a comma may end the SELECT list
// before the current token: anywhere in BigQuery, before FROM in Snowflake and
// ClickHouse (SELECT user_id, FROM events).
func (p *Parser) trailingSelectCommaAllowed() bool {
	switch p.dialectTyped {
	case dialect.BigQuery:
		return true
	case dialect.ClickHouse, dialect.Snowflake:
		return p.isType(models.TokenTypeFrom)
	}
	return false
}

// isOrderSiblingsBy reports whether the current tokens are Oracle
// ORDER SIBLINGS BY.
func (p *Parser) isOrderSiblingsBy() bool {
	return p.currentToken.Token.Type == models.TokenTypeOrder && p.dialectTyped == dialect.Oracle &&
		p.isSiblingsNext()
}

// isSiblingsNext reports whether the token after the current one is SIBLINGS.
func (p *Parser) isSiblingsNext() bool {
	return equalsUpper(p.peekToken().Token.Value, "SIBLINGS")
}

// parseDistinctModifier parses the optional DISTINCT [ON (...)] or ALL keyword
// immediately after SELECT. word is the synonym spelled instead of DISTINCT
// (DISTINCTROW, UNIQUE), "" otherwise.
func (p *Parser) parseDistinctModifier() (isDistinct bool, word string, distinctOnColumns []ast.Expression, err error) {
	// MySQL and MariaDB: DISTINCTROW is a synonym of DISTINCT.
	if v := p.currentToken.Token.Value; len(v) == len("DISTINCTROW") && p.currentToken.Token.Quote == 0 &&
		equalsUpper(v, "DISTINCTROW") && p.isMySQLFamily() {
		p.advance() // Consume DISTINCTROW
		return true, "DISTINCTROW", nil, nil
	}
	// Oracle: UNIQUE is a synonym of DISTINCT.
	if p.isType(models.TokenTypeUnique) && p.IsOracle() {
		p.advance() // Consume UNIQUE
		return true, "UNIQUE", nil, nil
	}
	if p.isType(models.TokenTypeDistinct) {
		isDistinct = true
		p.advance() // Consume DISTINCT

		// PostgreSQL DISTINCT ON (expr, ...)
		if p.isType(models.TokenTypeOn) {
			p.advance() // Consume ON

			if !p.isType(models.TokenTypeLParen) {
				return false, "", nil, p.expectedError("( after DISTINCT ON")
			}
			p.advance() // Consume (

			for {
				expr, e := p.parseExpression()
				if e != nil {
					return false, "", nil, e
				}
				distinctOnColumns = append(distinctOnColumns, expr)
				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance()
				if p.duckDB() && p.isType(models.TokenTypeRParen) {
					break
				}
			}

			if !p.isType(models.TokenTypeRParen) {
				return false, "", nil, p.expectedError(") after DISTINCT ON expression list")
			}
			p.advance() // Consume )
		}
	} else if p.isType(models.TokenTypeAll) && !(p.dialectTyped == dialect.ClickHouse && p.sharedNamePosition()) {
		p.advance() // ALL is the default; just consume it
	}
	return isDistinct, "", distinctOnColumns, nil
}

// isNonTopDialect reports whether the active dialect uses LIMIT/OFFSET or
// ROWNUM/FETCH FIRST instead of the SQL Server TOP clause.
func (p *Parser) isNonTopDialect() bool {
	switch p.dialect {
	case string(keywords.DialectMySQL), string(keywords.DialectPostgreSQL),
		string(keywords.DialectSQLite), string(keywords.DialectOracle):
		return true
	}
	return false
}

// parseTopClause parses the TOP n [PERCENT] [WITH TIES] clause of SQL Server,
// Snowflake, Redshift and ClickHouse. Returns nil when the current dialect has
// no TOP clause or TOP is absent.
//
// Note: "TOP" is detected via a string comparison rather than a dedicated token-type
// constant because the lexer does not define a TokenTypeTOP - it tokenises TOP as a
// plain identifier/keyword literal.  A future lexer enhancement could introduce
// models.TokenTypeTop and replace the word check below.
func (p *Parser) parseTopClause() (*ast.TopClause, error) {
	switch p.dialect {
	case string(keywords.DialectSQLServer):
		if !p.isUnquotedWord("TOP") {
			return nil, nil
		}
	case string(keywords.DialectSnowflake), string(keywords.DialectRedshift), string(keywords.DialectClickHouse):
		// Snowflake, Redshift and ClickHouse TOP <n>; a column named top is
		// left alone.
		if !p.isUnquotedWord("TOP") || p.peekToken().Token.Type != models.TokenTypeNumber {
			return nil, nil
		}
	default:
		return nil, nil
	}
	p.advance() // Consume TOP

	hasParen := p.isType(models.TokenTypeLParen)
	if hasParen {
		p.advance() // Consume (
	}

	var countExpr ast.Expression
	var err error
	if hasParen && (p.isType(models.TokenTypeSelect) || p.isType(models.TokenTypeWith)) {
		// TOP (SELECT ...): a scalar subquery gives the row count.
		pos := p.currentLocation()
		var sub ast.Statement
		if sub, err = p.parseSubquery(); err == nil {
			countExpr = &ast.SubqueryExpression{Subquery: sub, Pos: pos, Bare: true}
		}
	} else if hasParen {
		countExpr, err = p.parseExpression()
	} else {
		countExpr, err = p.parsePrimaryExpression()
	}
	if err != nil {
		return nil, goerrors.InvalidSyntaxError(
			fmt.Sprintf("expected expression after TOP: %v", err),
			p.currentLocation(),
			"",
		).WithCause(err)
	}

	if hasParen {
		if !p.isType(models.TokenTypeRightParen) {
			return nil, p.expectedError(") after TOP expression")
		}
		p.advance() // Consume )
	}

	topClause := &ast.TopClause{Count: countExpr, Parenthesized: hasParen}

	// PERCENT is a SQL Server (and, as before, Snowflake) modifier. Redshift
	// and ClickHouse take a plain row count: in ClickHouse "TOP 5 PERCENT a"
	// is a column named PERCENT. WITH TIES is read by SQL Server, Snowflake
	// and ClickHouse, not by Redshift.
	takesPercent := p.dialect != string(keywords.DialectRedshift) && p.dialect != string(keywords.DialectClickHouse)
	takesTies := p.dialect != string(keywords.DialectRedshift)

	// Optional PERCENT
	if takesPercent && (p.isType(models.TokenTypePercent) ||
		(p.currentToken.Token.Type == models.TokenTypeKeyword && equalsUpper(p.currentToken.Token.Value, "PERCENT"))) {
		topClause.IsPercent = true
		p.advance()
	}

	// Optional WITH TIES
	if takesTies && p.isType(models.TokenTypeWith) && p.peekToken().Token.Type == models.TokenTypeTies {
		topClause.WithTies = true
		p.advance() // Consume WITH
		p.advance() // Consume TIES

	}

	return topClause, nil
}

// parseSelectColumnList parses the comma-separated column/expression list in
// SELECT and returns it as an exact-size slice. Only the OUTPUT / RETURNING
// clauses (dml_common.go) use it; parseSelectStatement calls pushSelectColumns
// directly so it can copy the list straight into its co-allocated block.
func (p *Parser) parseSelectColumnList() ([]ast.Expression, error) {
	base := p.exprMark()
	defer p.exprDrop(base)
	if err := p.pushSelectColumns(p.dialectTyped == dialect.Oracle); err != nil {
		return nil, err
	}
	return p.exprPop(base), nil
}

// pushSelectColumns parses the SELECT list onto the expression scratch stack.
// The caller owns the region it grows: it takes a mark first, drops back to it
// on every error return (see scratch.go), and copies the region out once the
// list is complete.
func (p *Parser) pushSelectColumns(prefixes bool) error {
	// Guard: SELECT immediately followed by FROM is an error.
	if p.isType(models.TokenTypeFrom) {
		return goerrors.ExpectedTokenError(
			"column expression",
			"FROM",
			p.currentLocation(),
			"",
		).WithHint("SELECT requires at least one column expression before FROM")
	}

	for {
		var expr ast.Expression

		if p.duckDB() {
			var err error
			if expr, err = p.parseDuckDBSelectItem(); err != nil {
				return err
			}
			p.exprPush(expr)
			if !p.isType(models.TokenTypeComma) {
				return nil
			}
			p.advance() // Consume comma
			if p.atDuckDBSelectListEnd() {
				return nil // SELECT a, b, FROM t
			}
			continue
		}

		if prefixes && p.startsPrefixItem() {
			var err error
			if expr, err = p.parsePrefixItem(); err != nil {
				return err
			}
		} else if p.isType(models.TokenTypeAsterisk) || p.isType(models.TokenTypeMul) {
			// Both TokenTypeAsterisk and TokenTypeMul represent '*' in SQL.
			// The tokenizer may produce either depending on context.
			expr = &ast.Identifier{Name: "*", Pos: p.currentLocation()}
			p.advance()
			var err error
			if expr, err = p.parseStarModifiers(expr); err != nil {
				return err
			}
		} else if prefixes && p.isType(models.TokenTypePlaceholder) && p.dialectTyped == dialect.SQLServer && p.sqlServerSelectAssignmentAhead() {
			var err error
			expr, err = p.parseSQLServerSelectAssignment()
			if err != nil {
				return err
			}
		} else {
			var err error
			expr, err = p.parseExpression()
			if err != nil {
				return err
			}
			// t.* EXCLUDE (...) and other wildcard modifiers
			if id, ok := expr.(*ast.Identifier); ok && id.Name == "*" {
				if expr, err = p.parseStarModifiers(expr); err != nil {
					return err
				}
			} else if fc, ok := expr.(*ast.FunctionCall); ok && p.dialect == string(keywords.DialectClickHouse) &&
				strings.EqualFold(fc.Name, "COLUMNS") && p.isStarModifierStart() {
				// ClickHouse COLUMNS('regexp') APPLY (fn) ...
				if expr, err = p.parseStarModifiers(expr); err != nil {
					return err
				}
			}

			// Optional alias: AS name  or  implicit name (non-identifier expressions only).
			// A "," after the item (the common case) starts no alias.
			switch {
			case p.isType(models.TokenTypeComma):
				// No alias.
			case p.isType(models.TokenTypeAs):
				p.advance() // Consume AS
				var alias string
				var aliasQuote ast.NameQuote
				var aliasLiteral *ast.LiteralValue
				if p.isStringAlias() {
					// AS 'alias' (MySQL, MariaDB, SQLite, SQL Server): a string
					// literal names the column. It is the same alias as the
					// name written delimited, so it is recorded like one; the
					// literal is kept so formatting writes it as written.
					alias, aliasQuote, aliasLiteral = p.parseStringAlias()
				} else {
					if !p.isAliasAfterAS() && !p.sharedColumnWord() && !p.isUnreservedWord() {
						return p.expectedError("alias name after AS")
					}
					alias = p.currentToken.Token.Value
					aliasQuote = p.aliasNameQuote()
					p.advance()
				}
				expr = &ast.AliasedExpression{Expr: expr, Alias: alias, AliasQuote: aliasQuote, AliasLiteral: aliasLiteral}
			case p.oracleBulkCollect():
				// The PL/SQL INTO clause follows the select list.
			case p.canBeAlias() && !p.isSelectAliasRefused():
				// Implicit alias: SELECT expr name. canBeAlias refuses the
				// words that end the item or start the next statement.
				expr = &ast.AliasedExpression{Expr: expr, Alias: p.currentToken.Token.Value, AliasQuote: p.aliasNameQuote(), AliasBare: p.aliasKeepsAS()}
				p.advance()
			case p.isStringAlias():
				// Implicit string alias (SELECT id 'name'), where AS 'name'
				// is accepted too. Adjacent literals are consumed with the
				// expression (MySQL concatenation) before this point.
				alias, aliasQuote, aliasLiteral := p.parseStringAlias()
				expr = &ast.AliasedExpression{Expr: expr, Alias: alias, AliasQuote: aliasQuote, AliasLiteral: aliasLiteral, AliasBare: true}
			}
		}

		p.exprPush(expr)

		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume comma
		if selectListEndTypes.has(p.currentToken.Token.Type) && p.trailingSelectCommaAllowed() {
			break
		}
	}
	return nil
}

// aliasKeepsAS reports whether the current token, read as an alias, keeps
// AS exactly as the source wrote it when formatted: a double-quoted name in
// a dialect where a double-quoted token may be a string (MySQL without
// ANSI_QUOTES), where AS decides what it means, or a word the tokenizer
// reads as a keyword (TARGET, VALUE), which a fingerprint does not treat as
// a name and so keeps the AS in front of it.
func (p *Parser) aliasKeepsAS() bool {
	q := p.currentIdentQuote()
	if q == 0 {
		return p.currentToken.Token.Type != models.TokenTypeIdentifier
	}
	return q == '"' && p.doubleQuoteMayBeString()
}

// isStringAlias reports whether the current token is a string literal used as
// a column alias, which MySQL, MariaDB, SQLite and SQL Server accept.
func (p *Parser) isStringAlias() bool {
	if t := p.currentToken.Token.Type; t != models.TokenTypeString && t != models.TokenTypeSingleQuotedString {
		return false
	}
	return p.isMySQLFamily() || p.dialect == string(keywords.DialectSQLite) || p.dialect == string(keywords.DialectSQLServer)
}

// parseStringAlias consumes the string literal at the current token as a
// column alias and returns its name, the delimiter that writes it as a name,
// and the literal as written.
func (p *Parser) parseStringAlias() (string, ast.NameQuote, *ast.LiteralValue) {
	alias := p.currentToken.Token.Value
	quote := '"'
	if p.isMySQLFamily() {
		quote = '`'
	} else if p.dialect == string(keywords.DialectSQLServer) {
		quote = '['
	}
	aliasQuote := p.appendNamePartQuoted(0, quote)
	p.advance()
	return alias, aliasQuote, p.newStringLiteral(alias)
}

// Co-allocation blocks for SELECT statements. The sizes are chosen against Go's
// size classes: SelectStatement is 392 bytes and TableReference 144, so
// statement + From[1] + Columns[2] is 568 bytes and fills the 576-byte class
// (statement + From[1] alone, 536 bytes, lands in the same class).
// TestCoallocBlockSizes pins these sizes.
//
// Lifetime trade-off: a block is one heap object, so it stays alive while any
// part of it is referenced. A caller that keeps only stmt.Columns or
// stmt.From (and drops the statement) pins the whole block, up to 600 bytes,
// where separate allocations would have let the statement be collected. Parse
// trees are normally kept or released whole, so this costs nothing in the
// common case and saves one or two allocations per SELECT.
type selectStmt2 struct {
	stmt ast.SelectStatement
	from [1]ast.TableReference
	cols [2]ast.Expression
}

type selectStmt4 struct {
	stmt ast.SelectStatement
	from [1]ast.TableReference
	cols [4]ast.Expression
}

type selectStmtFrom struct {
	stmt ast.SelectStatement
	from [1]ast.TableReference
}

// newSelectStatement returns a SelectStatement whose Columns is a copy of cols
// with len == cap. When hasFrom, it also returns a one-element, zeroed buffer
// in the same allocation for the FROM clause's table list (nil otherwise; a
// caller that needs more than one table appends and reallocates).
func newSelectStatement(cols []ast.Expression, hasFrom bool) (*ast.SelectStatement, []ast.TableReference) {
	n := len(cols)
	if !hasFrom {
		stmt := &ast.SelectStatement{}
		if n > 0 {
			stmt.Columns = make([]ast.Expression, n)
			copy(stmt.Columns, cols)
		}
		return stmt, nil
	}
	switch {
	case n == 0:
		b := &selectStmtFrom{}
		return &b.stmt, b.from[:0:1]
	case n <= 2:
		b := &selectStmt2{}
		copy(b.cols[:], cols)
		b.stmt.Columns = b.cols[:n:n]
		return &b.stmt, b.from[:0:1]
	case n <= 4:
		b := &selectStmt4{}
		copy(b.cols[:], cols)
		b.stmt.Columns = b.cols[:n:n]
		return &b.stmt, b.from[:0:1]
	}
	b := &selectStmtFrom{}
	b.stmt.Columns = make([]ast.Expression, n)
	copy(b.stmt.Columns, cols)
	return &b.stmt, b.from[:0:1]
}

// isSelectAliasRefused reports whether the current word, though it could be
// an identifier, is never an implicit select-list alias because it starts
// what follows the select item.
//
// In SQL Server it is the statement words that tsqlStatementWords leaves out
// (THROW, which is not reserved, and the cursor, flow-control and maintenance
// statements of tsqlMoreStatementWords), so a script written without
// semicolons ("SELECT a\nTHROW", "SELECT a\nSHUTDOWN") keeps its next
// statement. They stay out of tsqlStatementWords, which would also change
// table aliases. TABLESAMPLE is the sampling clause in every dialect and a
// reserved word where it is supported, so "SELECT a TABLESAMPLE" is not an
// alias.
func (p *Parser) isSelectAliasRefused() bool {
	w := p.utilityWord(p.currentPos)
	if w == "TABLESAMPLE" {
		return true
	}
	return p.IsSQLServer() && (w == "THROW" || tsqlMoreStatementWords[w])
}

// supportsLockingClauseList reports whether a SELECT may carry more than one
// locking clause (FOR SHARE OF t1 FOR UPDATE OF t2): PostgreSQL and MySQL
// accept it; MariaDB, Oracle, SQL Server and SQLite reject it.
func (p *Parser) supportsLockingClauseList() bool {
	return p.dialectAllows(dialect.Generic, dialect.PostgreSQL, dialect.MySQL)
}
