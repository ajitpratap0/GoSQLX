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

// Package parser - dml_common.go
// Clauses shared by INSERT, UPDATE, DELETE and MERGE: statement modifiers,
// UPDATE/DELETE targets, SET assignments, OUTPUT, RETURNING and the
// single-table ORDER BY ... LIMIT row limit.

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

// dmlVerb selects the modifier set accepted by parseDMLModifiers.
type dmlVerb int

const (
	dmlInsert dmlVerb = iota
	dmlUpdate
	dmlDelete
)

// mysqlDMLModifiers lists the MySQL/MariaDB modifiers per statement verb.
var mysqlDMLModifiers = [...][]string{
	dmlInsert: {"LOW_PRIORITY", "HIGH_PRIORITY", "DELAYED", "IGNORE"},
	dmlUpdate: {"LOW_PRIORITY", "IGNORE"},
	dmlDelete: {"LOW_PRIORITY", "QUICK", "IGNORE"},
}

// sqliteConflictModifiers maps the SQLite OR <resolution> keyword to the
// stored modifier.
var sqliteConflictModifiers = [...][2]string{
	{"ROLLBACK", "OR ROLLBACK"},
	{"ABORT", "OR ABORT"},
	{"REPLACE", "OR REPLACE"},
	{"FAIL", "OR FAIL"},
	{"IGNORE", "OR IGNORE"},
}

// isMySQLFamily reports whether the dialect is MySQL or MariaDB.
func (p *Parser) isMySQLFamily() bool {
	return p.dialect == string(keywords.DialectMySQL) || p.isMariaDB()
}

// parseDMLModifiers consumes the dialect's statement modifiers written
// between INSERT/UPDATE/DELETE and the target (or INTO / FROM) and returns
// them upper-cased in source order.
func (p *Parser) parseDMLModifiers(verb dmlVerb) []string {
	var mods []string
	for {
		m := p.dmlModifierAt(verb)
		if m == "" {
			return mods
		}
		mods = append(mods, m)
	}
}

// dmlModifierAt consumes and returns one modifier at the current token, or
// returns "" without consuming anything.
func (p *Parser) dmlModifierAt(verb dmlVerb) string {
	switch {
	case p.isMySQLFamily():
		if !p.isType(models.TokenTypeIdentifier) && !p.isType(models.TokenTypeKeyword) {
			return ""
		}
		// A modifier is never followed by '.', ',' or AS; those make the
		// word a table name (UPDATE ignore SET ..., DELETE quick.t ...).
		switch p.peekToken().Token.Type {
		case models.TokenTypePeriod, models.TokenTypeComma, models.TokenTypeAs, models.TokenTypeSet:
			return ""
		}
		for _, m := range mysqlDMLModifiers[verb] {
			if equalsUpper(p.currentToken.Token.Value, m) {
				p.advance()
				return m
			}
		}
	case p.duckDB():
		if next := p.peekToken().Token.Value; verb == dmlInsert && p.isType(models.TokenTypeOr) &&
			(equalsUpper(next, "REPLACE") || equalsUpper(next, "IGNORE")) {
			p.advance() // OR
			p.advance() // REPLACE / IGNORE
			return "OR " + strings.ToUpper(next)
		}
	case p.dialect == string(keywords.DialectSQLite):
		if verb == dmlDelete || !p.isType(models.TokenTypeOr) {
			return ""
		}
		next := p.peekToken().Token.Value
		for _, m := range sqliteConflictModifiers {
			if equalsUpper(next, m[0]) {
				p.advance() // OR
				p.advance() // resolution
				return m[1]
			}
		}
	case p.dialect == string(keywords.DialectSnowflake):
		if verb == dmlInsert && equalsUpper(p.currentToken.Token.Value, "OVERWRITE") &&
			p.peekToken().Token.Type == models.TokenTypeInto {
			p.advance()
			return "OVERWRITE"
		}
	}
	return ""
}

// nextIsName reports whether the token after the current one is an
// identifier or a double-quoted name.
func (p *Parser) nextIsName() bool {
	if i := p.currentPos + 1; i < len(p.tokens) {
		t := p.tokens[i].Token.Type
		return t == models.TokenTypeIdentifier || t == models.TokenTypeDoubleQuotedString
	}
	return false
}

// isDMLOnly reports whether the current token is the PostgreSQL ONLY
// modifier before an UPDATE/DELETE target.
func (p *Parser) isDMLOnly() bool {
	if p.dialect != "" && p.dialect != string(keywords.DialectPostgreSQL) {
		return false
	}
	if !equalsUpper(p.currentToken.Token.Value, "ONLY") || p.isStringLiteral() {
		return false
	}
	next := p.peekToken().Token.Type
	return next == models.TokenTypeIdentifier || next == models.TokenTypeDoubleQuotedString
}

// isDMLOutputKeyword reports whether the current token is an unquoted SQL
// Server OUTPUT keyword.
func (p *Parser) isDMLOutputKeyword() bool {
	return p.dialect == string(keywords.DialectSQLServer) && p.isDMLOutputKeywordAt()
}

// isDMLOutputKeywordAt is isDMLOutputKeyword past its inline screen (SQL Server only).
func (p *Parser) isDMLOutputKeywordAt() bool {
	return p.dialect == string(keywords.DialectSQLServer) &&
		p.isType(models.TokenTypeIdentifier) &&
		equalsUpper(p.currentToken.Token.Value, "OUTPUT") &&
		!p.isQuotedIdentifierToken()
}

// isDMLTargetAlias reports whether the current token is a bare alias after
// an UPDATE/DELETE target name rather than the clause that follows it.
func (p *Parser) isDMLTargetAlias() bool {
	if p.isReservedTopName() {
		return false
	}
	t := p.currentToken.Token.Type
	return (t == models.TokenTypeIdentifier || t == models.TokenTypeDoubleQuotedString) && p.isDMLTargetAliasAt()
}

// isDMLTargetAliasAt is isDMLTargetAlias past its inline screen (an alias is an identifier).
func (p *Parser) isDMLTargetAliasAt() bool {
	if p.IsSQLite() && p.isWord("INDEXED") && p.peekValueIs(1, "BY") {
		return false
	}
	if p.dialectTyped.IsMySQLFamily() && p.isIndexHintStartAt() {
		return false
	}
	if !p.isIdentifier() {
		return false
	}
	return !p.isReturningKeyword() && !p.isDMLOutputKeyword() && !p.isTSQLStatementStart()
}

// parseDMLTargetRef parses one UPDATE/DELETE target: a possibly qualified
// table name with an optional alias, or a derived table (Oracle
// UPDATE (SELECT ...) SET, DELETE FROM (SELECT ...)).
func (p *Parser) parseDMLTargetRef() (ast.TableReference, error) {
	if p.isType(models.TokenTypeLParen) {
		return p.parseFromTableReference()
	}
	var ref ast.TableReference
	var dots ast.NameDots
	err := p.parseDMLTargetName(&ref.Name, &ref.NameQuote, &ref.Alias, &ref.AliasQuote, nil, &dots)
	if dots != 0 {
		ref.SetNameDots(dots)
	}
	return ref, err
}

// parseDMLTargetName parses a plain UPDATE/DELETE target: a possibly
// qualified table name with an optional alias. The alias is set only after
// the name parsed; on an error after AS only the name is set. When extras
// is present, a MariaDB FOR PORTION OF or Oracle partition extension can
// follow the name, before the alias.
func (p *Parser) parseDMLTargetName(name *string, nameQuote *ast.NameQuote, alias *string, aliasQuote *ast.NameQuote, extras *ast.DMLTargetFields, dots *ast.NameDots) error {
	from, noted := p.currentPos, p.hasLostDelimiter
	n, q, err := p.parseTableNameQuoted()
	if err != nil {
		return p.qualifiedNameError(err, "table name")
	}
	if p.hasLostDelimiter != noted {
		*dots = p.recoverNameDots(from)
	}
	*name, *nameQuote = n, q
	if extras != nil && p.isMariaDB() && p.isType(models.TokenTypeFor) && p.peekValueIs(1, "PORTION") {
		po, err := p.parseForPortionOf()
		if err != nil {
			return err
		}
		extras.PortionOf = po
	}
	if extras != nil && p.dialectTyped == dialect.Oracle && p.coverageOraclePartitionAhead() {
		if err := p.parseCoverageOracleDMLPartition(extras); err != nil {
			return err
		}
	}
	if p.isType(models.TokenTypeAs) {
		p.advance() // Consume AS
		if !p.isIdentifier() || p.isReservedTopName() {
			return p.expectedError("alias after AS")
		}
		*alias, *aliasQuote = p.currentToken.Token.Value, p.currentNameQuote()
		p.advance()
	} else if p.isDMLTargetAlias() {
		*alias, *aliasQuote = p.currentToken.Token.Value, p.currentNameQuote()
		p.advance()
	}
	return nil
}

// parseForPortionOf parses the MariaDB "FOR PORTION OF period FROM x TO y"
// of UPDATE and DELETE; the current token is FOR.
func (p *Parser) parseForPortionOf() (*ast.ForPortionOf, error) {
	p.advance() // Consume FOR
	p.advance() // Consume PORTION
	if !p.isUnquotedWord("OF") {
		return nil, p.expectedError("OF after PORTION")
	}
	p.advance() // Consume OF
	if !p.isIdentifier() && !p.isNonReservedKeyword() {
		return nil, p.expectedError("period name")
	}
	po := &ast.ForPortionOf{Period: p.currentToken.Token.Value, PeriodQuote: p.currentNameQuote()}
	p.advance()
	if !p.isType(models.TokenTypeFrom) {
		return nil, p.expectedError("FROM")
	}
	p.advance() // Consume FROM
	var err error
	if po.From, err = p.parseExpression(); err != nil {
		return nil, err
	}
	if !p.isUnquotedWord("TO") {
		return nil, p.expectedError("TO")
	}
	p.advance() // Consume TO
	if po.To, err = p.parseExpression(); err != nil {
		return nil, err
	}
	return po, nil
}

// dmlTargetQuotes points to the TableNameQuote and AliasQuote fields of the
// UPDATE / DELETE statement being parsed.
type dmlTargetQuotes struct {
	name, alias *ast.NameQuote
	dots        ast.NameDots
}

// finishDMLExtras returns a heap copy of x for the statement's Extras, or nil
// when the statement uses none of the dialect-specific fields, so that a plain
// UPDATE / DELETE carries no Extras.
func finishDMLExtras(x *ast.DMLTargetFields) *ast.DMLTargetFields {
	if x.IsZero() {
		return nil
	}
	c := *x
	return &c
}

// parseDMLTargets parses the target list of UPDATE/DELETE. The first target
// is stored in *name / *alias when it is a plain table name and in d.Tables
// otherwise; further comma-separated targets (multi=true, MySQL multi-table
// forms) go to d.Tables. When the first target is parenthesized it is also
// copied to *paren (if paren is not nil) and isParen is set; otherwise it is
// fully described by *name, *alias and their quotes in q.
func (p *Parser) parseDMLTargets(name, alias *string, q *dmlTargetQuotes, d *ast.DMLTargetFields, multi bool, paren *ast.TableReference) (isParen bool, err error) {
	if !p.isType(models.TokenTypeLParen) {
		// A plain table name: parsed straight into the statement, without
		// building a TableReference.
		var n, a string
		var nq, aq ast.NameQuote
		if err := p.parseDMLTargetName(&n, &nq, &a, &aq, d, &q.dots); err != nil {
			return false, err
		}
		if p.isType(models.TokenTypeWith) && p.dialectTyped == dialect.SQLServer && p.peekTypeAt(1) == models.TokenTypeLParen {
			if err := p.parseSQLServerTargetHints(d); err != nil {
				return false, err
			}
		}
		*name, *alias = n, a
		*q.name, *q.alias = nq, aq
	} else {
		if err := p.parseDMLParenTarget(name, alias, q, d, paren); err != nil {
			return false, err
		}
		isParen = true
	}
	if paren != nil && !isParen && p.isIndexHintStart() {
		if err := p.mysqlMariaDBFirstUpdateHints(d); err != nil {
			return false, err
		}
	}
	for multi && p.isType(models.TokenTypeComma) {
		p.advance() // Consume ,
		ref, err := p.parseDMLTargetRef()
		if err != nil {
			return isParen, err
		}
		if paren != nil && p.isIndexHintStart() {
			if err := p.mysqlMariaDBUpdateRefHints(&ref); err != nil {
				return isParen, err
			}
		}
		d.Tables = append(d.Tables, ref)
	}
	return isParen, nil
}

// parseDMLParenTarget parses a parenthesized first UPDATE/DELETE target for
// parseDMLTargets. It is a function of its own so that the TableReference it
// needs is not part of parseDMLTargets' frame.
func (p *Parser) parseDMLParenTarget(name, alias *string, q *dmlTargetQuotes, d *ast.DMLTargetFields, paren *ast.TableReference) error {
	first, err := p.parseFromTableReference()
	if err != nil {
		return err
	}
	if first.Subquery == nil && first.SetSubquery == nil && first.TableFunc == nil {
		*name, *alias = first.Name, first.Alias
		*q.name, *q.alias = first.NameQuote, first.AliasQuote
		q.dots = first.NameDots()
	} else {
		d.Tables = append(d.Tables, first)
	}
	if paren != nil {
		*paren = first
	}
	return nil
}

// isWordToken reports whether the current token is a bare word (identifier
// or keyword), as opposed to a literal, operator or punctuation.
func (p *Parser) isWordToken() bool {
	if p.isIdentifier() {
		return true
	}
	if p.isStringLiteral() || p.isType(models.TokenTypeNumber) {
		return false
	}
	v := p.currentToken.Token.Value
	if v == "" {
		return false
	}
	c := v[0]
	return c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z')
}

// parseAssignmentTarget parses the left side of a SET assignment: a column,
// a qualified column (t.c), a column tuple ((a, b)) or a variable (@v).
func (p *Parser) parseAssignmentTarget() (ast.Expression, error) {
	if p.isType(models.TokenTypeLParen) {
		p.advance() // Consume (
		tuple := &ast.TupleExpression{}
		// Heap-built, but of a type ReleaseAST recycles: count it so the release
		// walk still runs and keeps returning it to the pool.
		p.notePooledDraw()
		for {
			col, err := p.parseAssignmentColumn()
			if err != nil {
				return nil, err
			}
			tuple.Expressions = append(tuple.Expressions, col)
			if !p.isType(models.TokenTypeComma) {
				break
			}
			p.advance() // Consume ,
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )
		return tuple, nil
	}
	if p.isType(models.TokenTypePlaceholder) {
		// SQL Server / MySQL variable target: SET @v = expr.
		return p.parsePrimaryExpression()
	}
	return p.parseAssignmentColumn()
}

// parseAssignmentColumn parses a possibly qualified column name. Keyword
// words are accepted as names here (SET key = ..., SET status = ...) since an
// assignment target can only be a column.
func (p *Parser) parseAssignmentColumn() (ast.Expression, error) {
	if !p.isWordToken() {
		return nil, p.expectedError("column name")
	}
	q, start := p.currentIdentQuote(), p.currentPos
	ident := &ast.Identifier{
		Name:       p.currentToken.Token.Value,
		Pos:        p.currentLocation(),
		Quoted:     q == '"',
		QuoteStyle: q,
	}
	if p.nameQuoteRelevant(q) {
		ident.Quotes = p.appendNamePartQuoted(0, q)
	}
	bareReserved := q == 0 && p.isBareReservedWord()
	p.advance()
	for p.isType(models.TokenTypePeriod) && !p.isWriteSuffix() {
		p.advance() // Consume .
		if !p.isWordToken() {
			return nil, p.expectedError("column name after .")
		}
		if ident.Table == "" {
			ident.Table = ident.Name
		} else {
			ident.Table += "." + ident.Name
		}
		ident.Name = p.currentToken.Token.Value
		q = p.currentIdentQuote()
		ident.Quoted = q == '"'
		if q != 0 {
			ident.QuoteStyle = q
		}
		if ident.Quotes != 0 || p.nameQuoteRelevant(q) {
			ident.Quotes = p.appendNamePartQuoted(ident.Quotes, q)
		}
		bareReserved = bareReserved || q == 0 && p.isBareReservedWord()
		p.advance()
	}
	if bareReserved {
		ident.Quotes = ident.Quotes.WithBareHash(true)
	}
	if ident.Quotes != 0 && strings.IndexByte(ident.Table, '.') >= 0 {
		p.identifierNameDots(ident, start) // SET "a.b".c = 1
	}
	if p.IsPostgreSQL() && p.isType(models.TokenTypeLBracket) {
		return p.postgresSubscriptTarget(ident)
	}
	return ident, nil
}

// parseDMLValue parses a value in a SET assignment or VALUES row, accepting
// the DEFAULT keyword.
func (p *Parser) parseDMLValue() (ast.Expression, error) {
	if p.isType(models.TokenTypeDefault) {
		switch p.peekToken().Token.Type {
		case models.TokenTypeLParen, models.TokenTypePeriod:
			// DEFAULT(col) or a column named default: an expression.
		default:
			p.advance() // Consume DEFAULT
			return &ast.DefaultExpr{}, nil
		}
	}
	return p.parseExpression()
}

// parseAssignments parses "target = value [, ...]" (the SET list of UPDATE,
// ON CONFLICT DO UPDATE and ON DUPLICATE KEY UPDATE). context names the
// clause in errors.
func (p *Parser) parseAssignments(context string) ([]ast.UpdateExpression, error) {
	var updates []ast.UpdateExpression
	for {
		col, err := p.parseAssignmentTarget()
		if err != nil {
			return nil, err
		}
		if p.isType(models.TokenTypePeriod) && context == "SET" && p.isWriteSuffix() {
			write, err := p.parseSQLServerWrite(col)
			if err != nil {
				return nil, err
			}
			updates = append(updates, write)
			if !p.matchType(models.TokenTypeComma) {
				return updates, nil
			}
			continue
		}
		compound, err := p.parseAssignmentOperator()
		if err != nil {
			return nil, err
		}
		value, err := p.parseDMLValue()
		if err != nil {
			return nil, goerrors.InvalidSyntaxError(
				fmt.Sprintf("failed to parse %s value: %v", context, err),
				p.currentLocation(),
				"",
			).WithCause(err)
		}
		if compound != "" {
			column, ok := col.(*ast.Identifier)
			if !ok {
				return nil, p.expectedError("a column before " + compound + "=")
			}
			read := *column // the pools must not get one node twice
			value = ast.NewCompoundAssignment(&read, compound, value, column.Pos)
		}
		updates = append(updates, ast.UpdateExpression{Column: col, Value: value})
		if !p.isType(models.TokenTypeComma) {
			return updates, nil
		}
		p.advance() // Consume ,
		if p.duckDB() && p.isDuckDBListEnd() {
			return updates, nil // SET a = 1, WHERE ...
		}
	}
}

// parseAssignmentOperator consumes the = of a SET assignment or, for SQL
// Server, a compound operator such as += and returns the + of it. The
// tokenizer reads += as + and =, which must touch.
func (p *Parser) parseAssignmentOperator() (string, error) {
	if p.isType(models.TokenTypeEq) {
		p.advance() // Consume =
		return "", nil
	}
	if p.dialectTyped == dialect.SQLServer {
		op, next := p.currentToken, p.peekToken()
		if v := op.Token.Value; ast.IsCompoundAssignmentOperator(v) &&
			next.Token.Type == models.TokenTypeEq && next.Start == op.End {
			p.advance() // Consume the operator
			p.advance() // Consume =
			return v, nil
		}
	}
	return "", p.expectedError("=")
}

// parseDMLOutputClause parses the SQL Server OUTPUT clause; the current token
// must be OUTPUT. Items may carry aliases; an INTO target with an optional
// column list may follow.
func (p *Parser) parseDMLOutputClause() ([]ast.Expression, *ast.OutputInto, error) {
	p.advance() // Consume OUTPUT
	items, err := p.parseSelectColumnList()
	if err != nil {
		return nil, nil, err
	}
	if !p.isType(models.TokenTypeInto) {
		return items, nil, nil
	}
	p.advance() // Consume INTO
	into, err := p.parseSQLServerOutputInto()
	if err != nil {
		return nil, nil, err
	}
	return items, into, nil
}

// parseReturningClause parses "RETURNING items [INTO targets]"; the current
// token must be RETURNING. Items may carry aliases (RETURNING id AS new_id).
func (p *Parser) parseReturningClause(aliases *[]ast.ReturningAlias) ([]ast.Expression, []ast.Expression, error) {
	p.advance() // Consume RETURNING
	if aliases != nil && p.IsPostgreSQL() && p.isWord("WITH") {
		var err error
		*aliases, err = p.postgresReturningAliases()
		if err != nil {
			return nil, nil, err
		}
	}
	plsql := p.scope == scopePLSQL && p.IsOracle()
	var items []ast.Expression
	var err error
	if plsql {
		items, err = p.plsqlReturningItems()
	} else {
		items, err = p.parseSelectColumnList()
	}
	if err != nil {
		return nil, nil, goerrors.InvalidSyntaxError(
			fmt.Sprintf("failed to parse RETURNING column: %v", err),
			p.currentLocation(),
			"",
		).WithCause(err)
	}
	bulk := plsql && p.oracleBulkCollect()
	if bulk {
		p.advance() // BULK
		p.advance() // COLLECT
	}
	if !p.isType(models.TokenTypeInto) {
		if plsql {
			return nil, nil, p.expectedError("INTO or BULK COLLECT INTO")
		}
		return items, nil, nil
	}
	p.advance() // Consume INTO
	var into []ast.Expression
	for {
		if bulk && !p.isIdentifier() && !p.isType(models.TokenTypePlaceholder) {
			return nil, nil, p.expectedError("collection target")
		}
		target, err := p.parsePrimaryExpression()
		if err != nil {
			return nil, nil, err
		}
		into = append(into, target)
		if !p.isType(models.TokenTypeComma) {
			return items, into, nil
		}
		p.advance() // Consume ,
	}
}

// parseDMLOrderLimit parses the single-table row limit of UPDATE / DELETE:
// [ORDER BY ...] [LIMIT n] (MySQL, MariaDB, SQLite). LIMIT is accepted in
// every dialect, as before; ORDER BY only where the dialect has it.
func (p *Parser) parseDMLOrderLimit(d *ast.DMLTargetFields) error {
	if t := p.currentToken.Token.Type; t != models.TokenTypeOrder && t != models.TokenTypeLimit {
		return nil // neither clause follows
	}
	return p.parseDMLOrderLimitAt(d)
}

// parseDMLOrderLimitAt is parseDMLOrderLimit at ORDER or LIMIT.
func (p *Parser) parseDMLOrderLimitAt(d *ast.DMLTargetFields) error {
	if p.isType(models.TokenTypeOrder) &&
		(p.isMySQLFamily() || p.dialect == string(keywords.DialectSQLite)) {
		orderBy, err := p.parseOrderByClause()
		if err != nil {
			return err
		}
		d.OrderBy = orderBy
	}
	if p.isType(models.TokenTypeLimit) {
		p.advance() // Consume LIMIT
		limit, err := p.parsePrimaryExpression()
		if err != nil {
			return goerrors.InvalidSyntaxError(
				fmt.Sprintf("failed to parse LIMIT value: %v", err),
				p.currentLocation(),
				"",
			).WithCause(err)
		}
		d.Limit = limit
	}
	return nil
}
