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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// Only these calls need to inspect individual arguments for FORMAT JSON,
// name/value pairs, a bare SELECT or other SQL/JSON syntax.
func jsonFunctionArgs(name string) bool {
	return postgresConstructor(name) || hasJSONTail(name) || equalsUpper(name, "JSON_TABLE")
}

// RETURNING can follow the opening parenthesis of a constructor with no
// elements. A lone identifier named returning remains an ordinary argument.
func (p *Parser) emptyJSONConstructor(name string) bool {
	return (p.IsPostgreSQL() || p.IsOracle() || p.IsSQLServer()) &&
		(equalsUpper(name, "JSON_OBJECT") || equalsUpper(name, "JSON_ARRAY")) &&
		p.peekTypeAt(1) != models.TokenTypeRParen
}

func (p *Parser) jsonTailAllowed(name string) bool {
	if len(name) < 4 || name[0]|32 != 'j' {
		return false
	}
	switch p.dialectTyped {
	case dialect.SQLServer:
		return equalsUpper(name, "JSON_VALUE") || equalsUpper(name, "JSON_QUERY") || jsonConstructor(name)
	case dialect.MySQL:
		return equalsUpper(name, "JSON_VALUE")
	case dialect.PostgreSQL:
		return postgresConstructor(name) || hasJSONTail(name) && !equalsUpper(name, "JSON_TRANSFORM")
	case dialect.Oracle:
		return hasJSONTail(name) || jsonConstructor(name)
	case dialect.Generic, dialect.Unknown:
		return hasJSONTail(name)
	}
	return false
}

func jsonConstructor(name string) bool {
	return equalsUpper(name, "JSON_OBJECT") || equalsUpper(name, "JSON_ARRAY") || equalsUpper(name, "JSON_OBJECTAGG") || equalsUpper(name, "JSON_ARRAYAGG")
}

func (p *Parser) isJSONTailStart() bool {
	switch p.wordAt(0) {
	case "PASSING", "RETURNING", "WITH", "WITHOUT", "KEEP", "OMIT", "DEFAULT", "NULL", "ERROR", "EMPTY", "ABSENT", "TRUE", "FALSE", "UNKNOWN", "STRICT", "ASCII", "PRETTY", "TRUNCATE":
		return true
	}
	return false
}

func (p *Parser) isJSONArrayQuery(name string) bool {
	return p.dialectTyped == dialect.PostgreSQL && equalsUpper(name, "JSON_ARRAY") && p.isAnyType(models.TokenTypeSelect, models.TokenTypeWith, models.TokenTypeValues)
}

func (p *Parser) parseJSONArrayQuery() (ast.Expression, argForm, error) {
	pos := p.currentLocation()
	// As in INSERT ... SELECT, a trailing RETURNING belongs to the
	// enclosing construct. Do not consume it as a table alias.
	prev, scope := p.dmlReturning, p.scope
	p.dmlReturning, p.scope = true, scopeJSONArray
	var q ast.Statement
	var err error
	if p.isType(models.TokenTypeValues) {
		q, err = p.parseValuesQuery()
	} else {
		q, err = p.parseQuerySource()
	}
	p.dmlReturning, p.scope = prev, scope
	if err != nil {
		return nil, argLast, err
	}
	var arg ast.Expression = &ast.SubqueryExpression{Subquery: q, Bare: true, Pos: pos}
	if p.isWord("FORMAT") {
		arg, err = p.parseJSONFormat(arg)
		if err != nil {
			return nil, argLast, err
		}
	}
	p.exprPushOutOfLine(arg)
	return arg, argLast, nil
}

func (p *Parser) jsonFormatAllowed(name string) bool {
	return p.dialectTyped.SupportsJSONPassing() && jsonFunctionArgs(name) && !equalsUpper(name, "JSON_TRANSFORM") && (!equalsUpper(name, "JSON") || p.IsPostgreSQL())
}

func (p *Parser) parseJSONFormat(value ast.Expression) (*ast.JSONFormat, error) {
	pos := p.currentLocation()
	if !p.takeWords("FORMAT", "JSON") {
		return nil, p.expectedError("FORMAT JSON")
	}
	f := &ast.JSONFormat{Value: value, Pos: pos}
	if p.IsPostgreSQL() && p.takeWords("ENCODING") {
		if !p.takeWords("UTF8") {
			return nil, p.expectedError("UTF8 after ENCODING")
		}
		f.Encoding = "UTF8"
	}
	return f, nil
}

func (p *Parser) parseJSONPassing(c *ast.JSONClauses) error {
	if !p.dialectTyped.SupportsJSONPassing() || !p.takeWords("PASSING") {
		return nil
	}
	for {
		v, err := p.parseExpression()
		if err != nil {
			return err
		}
		if !p.matchType(models.TokenTypeAs) || !p.isAliasAfterAS() {
			return p.expectedError("AS name in PASSING")
		}
		c.Passing = append(c.Passing, &ast.AliasedExpression{Expr: v, Alias: p.currentToken.Token.Value, AliasQuote: p.currentNameQuote()})
		p.advance()
		if !p.matchType(models.TokenTypeComma) {
			return nil
		}
	}
}

func (p *Parser) parseJSONTailInto(name string, call *ast.FunctionCall) error {
	c := &call.EnsureExtras().JSONClauses
	name = strings.ToUpper(name)
	switch name {
	case "JSON", "JSON_OBJECT", "JSON_OBJECTAGG", "JSON_ARRAY", "JSON_ARRAYAGG":
		return p.jsonConstructorClauses(name, call, c)
	case "JSON_VALUE", "JSON_QUERY", "JSON_EXISTS":
		if len(call.Arguments) != 2 {
			return p.expectedError("document and JSON path")
		}
		if _, ok := call.Arguments[1].(*ast.JSONFormat); ok {
			return p.expectedError("unformatted JSON path")
		}
		if err := p.parseJSONPassing(c); err != nil {
			return err
		}
	}
	if name != "JSON_EXISTS" && !(name == "JSON_QUERY" && p.IsSQLServer()) {
		if err := p.jsonReturning(name, c); err != nil {
			return err
		}
	}
	if name == "JSON_SERIALIZE" || name == "JSON_QUERY" && p.IsOracle() {
		p.jsonOptions(c, "PRETTY", "ASCII", "TRUNCATE")
	}
	if name == "JSON_QUERY" {
		p.jsonWrapperQuotes(c)
	}
	if p.IsSQLServer() || name == "JSON_TRANSFORM" {
		return nil
	}
	if name == "JSON_SERIALIZE" && !p.IsOracle() {
		return nil
	}
	return p.jsonBehaviors(name, c)
}

func (p *Parser) jsonConstructorClauses(name string, f *ast.FunctionCall, c *ast.JSONClauses) error {
	if name == "JSON" && len(f.Arguments) != 1 {
		return p.expectedError("one argument to JSON")
	}
	object := name == "JSON_OBJECT" || name == "JSON_OBJECTAGG"
	if name != "JSON" && p.sqlServerJSONNullClause() {
		if len(f.Arguments) == 0 {
			return p.expectedError("a value before ON NULL")
		}
		v := f.Arguments[0]
		if format, ok := v.(*ast.JSONFormat); ok {
			v = format.Value
		}
		if q, ok := v.(*ast.SubqueryExpression); ok && q.Bare {
			return p.expectedError("RETURNING or ) after query")
		}
		if err := p.jsonBehaviors(name, c); err != nil {
			return err
		}
	}
	unique := false
	if !p.IsSQLServer() && (name == "JSON" || object) {
		unique = p.jsonUnique(c)
	}
	if name != "JSON" {
		if err := p.jsonReturning(name, c); err != nil {
			return err
		}
	}
	if p.IsOracle() {
		p.jsonOptions(c, "STRICT")
		if object && !unique {
			p.jsonUnique(c)
		}
	}
	return nil
}

func (p *Parser) jsonUnique(c *ast.JSONClauses) bool {
	pos := p.currentLocation()
	word := p.wordAt(0)
	if word != "WITH" && word != "WITHOUT" {
		return false
	}
	if !p.IsPostgreSQL() && p.wordAt(2) != "KEYS" || !p.takeWords(word, "UNIQUE") {
		return false
	}
	kw := word + " UNIQUE"
	if p.takeWords("KEYS") {
		kw += " KEYS"
	}
	c.Tail = append(c.Tail, &ast.KeywordArgument{Keyword: kw, Pos: pos})
	return true
}

func (p *Parser) jsonOptions(c *ast.JSONClauses, words ...string) {
	for _, word := range words {
		pos := p.currentLocation()
		if p.takeWords(word) {
			c.Tail = append(c.Tail, &ast.KeywordArgument{Keyword: word, Pos: pos})
		}
	}
}

func (p *Parser) jsonReturning(name string, c *ast.JSONClauses) error {
	pos := p.currentLocation()
	if !p.takeWords("RETURNING") {
		return nil
	}
	typ, err := p.parseDataType()
	if err != nil {
		return err
	}
	switch p.dialectTyped {
	case dialect.MySQL:
		if !isMySQLJSONValueType(typ) {
			return p.expectedError("MySQL JSON_VALUE cast type such as SIGNED, CHAR(n) or DECIMAL")
		}
	case dialect.SQLServer:
		if name == "JSON_VALUE" {
			if !sqlServerJSONValueType(typ) {
				return p.expectedError("SQL Server JSON_VALUE return type")
			}
		} else if !equalsUpper(typ, "JSON") {
			return p.expectedError("RETURNING JSON")
		}
	}
	c.Tail = append(c.Tail, &ast.KeywordArgument{Keyword: "RETURNING", TypeName: typ, Pos: pos})
	if p.IsPostgreSQL() && p.isWord("FORMAT") && name != "JSON_VALUE" {
		format, err := p.parseJSONFormat(nil)
		if err != nil {
			return err
		}
		c.Tail = append(c.Tail, format)
	}
	return nil
}

func sqlServerJSONValueType(typ string) bool {
	base, _, _ := strings.Cut(typ, "(")
	switch strings.ToUpper(base) {
	case "VARCHAR", "NVARCHAR", "CHAR", "NCHAR", "TINYINT", "SMALLINT", "INT", "BIGINT", "DECIMAL", "NUMERIC", "FLOAT", "REAL", "DATE", "TIME", "DATETIME2", "DATETIMEOFFSET":
		return true
	}
	return false
}

func (p *Parser) jsonWrapperQuotes(c *ast.JSONClauses) {
	pos := p.currentLocation()
	if p.IsSQLServer() {
		if p.takeWords("WITH", "ARRAY", "WRAPPER") {
			c.Tail = append(c.Tail, &ast.KeywordArgument{Keyword: "WITH ARRAY WRAPPER", Pos: pos})
		}
		return
	}
	word := p.wordAt(0)
	if word == "WITH" || word == "WITHOUT" {
		n := 1
		kw := word
		if cond := p.wordAt(n); word == "WITH" && (cond == "CONDITIONAL" || cond == "UNCONDITIONAL") {
			kw += " " + cond
			n++
		}
		if p.wordAt(n) == "ARRAY" {
			kw += " ARRAY"
			n++
		}
		if p.wordAt(n) == "WRAPPER" {
			for range n + 1 {
				p.advance()
			}
			c.Tail = append(c.Tail, &ast.KeywordArgument{Keyword: kw + " WRAPPER", Pos: pos})
		}
	}
	pos = p.currentLocation()
	if word := p.wordAt(0); p.IsPostgreSQL() && (word == "KEEP" || word == "OMIT") && p.takeWords(word, "QUOTES") {
		kw := word + " QUOTES"
		if p.takeWords("ON", "SCALAR", "STRING") {
			kw += " ON SCALAR STRING"
		}
		c.Tail = append(c.Tail, &ast.KeywordArgument{Keyword: kw, Pos: pos})
	}
}

func (p *Parser) jsonBehaviors(name string, c *ast.JSONClauses) error {
	empty, onError := false, false
	for {
		action := p.wordAt(0)
		switch action {
		case "NULL", "ERROR", "DEFAULT", "EMPTY", "TRUE", "FALSE", "UNKNOWN", "ABSENT":
		default:
			return nil
		}
		b := &ast.JSONBehavior{Action: action, Pos: p.currentLocation()}
		p.advance()
		if b.Action == "DEFAULT" {
			v, err := p.parseExpression()
			if err != nil {
				return err
			}
			b.Default = v
		} else if b.Action == "EMPTY" && (p.isWord("ARRAY") || p.isWord("OBJECT")) {
			b.Action += " " + p.wordAt(0)
			p.advance()
		}
		if !p.matchType(models.TokenTypeOn) {
			return p.expectedError("ON after JSON action")
		}
		b.Target = p.wordAt(0)
		if !p.jsonActionAllowed(name, b) {
			return p.expectedError("valid " + name + " handler")
		}
		switch b.Target {
		case "EMPTY":
			if empty || onError && (p.IsPostgreSQL() || p.IsMySQL()) {
				return p.expectedError("ON EMPTY before ON ERROR, once")
			}
			empty = true
		case "ERROR":
			if onError {
				return p.expectedError("only one ON ERROR")
			}
			onError = true
		}
		p.advance()
		c.Tail = append(c.Tail, b)
		if b.Target == "NULL" {
			return nil
		}
	}
}

// jsonActionAllowed checks each behavior against the function (or the
// corresponding kind of JSON_TABLE column), not just its dialect.
func (p *Parser) jsonActionAllowed(name string, b *ast.JSONBehavior) bool {
	if jsonConstructor(name) {
		return b.Target == "NULL" && (b.Action == "ABSENT" || b.Action == "NULL")
	}
	if b.Target != "ERROR" && b.Target != "EMPTY" {
		return false
	}
	switch name {
	case "JSON_TABLE":
		return b.Target == "ERROR" && (b.Action == "ERROR" || p.IsPostgreSQL() && b.Action == "EMPTY" || p.IsOracle() && b.Action == "NULL")
	case "JSON_EXISTS":
		return b.Target == "ERROR" && (b.Action == "ERROR" || b.Action == "TRUE" || b.Action == "FALSE" || b.Action == "UNKNOWN" && p.IsPostgreSQL())
	case "JSON_VALUE":
		return b.Action == "NULL" || b.Action == "ERROR" || b.Action == "DEFAULT"
	case "JSON_QUERY":
		return b.Action == "NULL" || b.Action == "ERROR" || b.Action == "EMPTY" || b.Action == "EMPTY ARRAY" || b.Action == "EMPTY OBJECT" || b.Action == "DEFAULT" && p.IsPostgreSQL()
	case "JSON_SERIALIZE":
		return b.Target == "ERROR" && (b.Action == "ERROR" || b.Action == "NULL" || b.Action == "EMPTY")
	}
	return false
}

func (p *Parser) jsonArgumentFormat(name string, arg ast.Expression) (ast.Expression, error) {
	if entry, ok := arg.(*ast.JSONObjectEntry); ok {
		if p.wordAt(2) != "ENCODING" && p.takeWords("FORMAT", "JSON") {
			entry.FormatJSON = true
			return entry, nil
		}
		format, err := p.parseJSONFormat(entry.Value)
		if err != nil {
			return nil, err
		}
		entry.Value = format
		return entry, nil
	}
	value, err := p.parseJSONFormat(arg)
	if err != nil {
		return nil, err
	}
	switch strings.ToUpper(name) {
	case "JSON_QUERY", "JSON_VALUE", "JSON_EXISTS", "JSON_TABLE":
		if !p.isType(models.TokenTypeComma) && !(p.IsOracle() && equalsUpper(name, "JSON_TABLE") && p.isJSONTableClause()) {
			return nil, p.expectedError("comma before JSON path")
		}
	case "JSON_OBJECT", "JSON_OBJECTAGG":
		return nil, p.expectedError("name/value pair before FORMAT JSON")
	}
	return value, nil
}

// FORMAT JSON ends a JSON_ARRAY query. In particular, FORMAT is not an
// implicit table or select-list alias here.
func (p *Parser) isJSONArrayFormat() bool {
	return p.scope == scopeJSONArray && p.isUnquotedWord("FORMAT") && p.wordAt(1) == "JSON"
}

// JSON_TABLE has one path argument carrying the row clauses. Oracle can
// omit the row path and put COLUMNS immediately after the document.
func (p *Parser) isJSONTableClause() bool {
	switch p.dialectTyped {
	case dialect.MySQL, dialect.MariaDB, dialect.Unknown:
		return p.isWord("COLUMNS")
	case dialect.Oracle:
		return p.isWord("COLUMNS") || p.isWord("ERROR") || p.isWord("NULL") || p.isWord("PASSING")
	case dialect.PostgreSQL:
		return p.isWord("COLUMNS") || p.isWord("AS") || p.isWord("PASSING")
	}
	return false
}

func (p *Parser) jsonTableArgument(head ast.Expression, argc int) (*ast.ClauseArgument, error) {
	if argc != 2 && !(argc == 1 && p.IsOracle()) {
		return nil, p.expectedError("document and row path in JSON_TABLE")
	}
	arg := &ast.ClauseArgument{Head: head, Pos: p.currentLocation()}
	t, err := p.parseJSONTable(false)
	if err != nil {
		return nil, err
	}
	arg.Table = t
	// Keep the public MySQL Clause field as a derived compatibility view.
	// Rendering and tree walks always use Table.
	if p.IsMySQL() {
		arg.Clause = t.SQL()
	}
	return arg, nil
}

func (p *Parser) parseJSONTable(nested bool) (*ast.JSONTable, error) {
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	t := &ast.JSONTable{}
	if p.IsPostgreSQL() && p.matchType(models.TokenTypeAs) {
		if !p.isAliasAfterAS() {
			return nil, p.expectedError("JSON_TABLE path name")
		}
		t.PathName = &ast.Ident{Name: p.currentToken.Token.Value, Quote: p.aliasNameQuote()}
		p.advance()
	}
	if !nested {
		if err = p.parseJSONPassing(&t.JSONClauses); err != nil {
			return nil, err
		}
		if p.IsOracle() {
			t.BeforeColumns = true
			if err = p.jsonBehaviors("JSON_TABLE", &t.JSONClauses); err != nil {
				return nil, err
			}
		}
	}
	if !p.takeWords("COLUMNS") || !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("COLUMNS (")
	}
	for {
		col, err := p.parseJSONTableColumn()
		if err != nil {
			return nil, err
		}
		if t.Columns == nil {
			t.Columns = make([]*ast.JSONTableColumn, 0, 4)
		}
		t.Columns = append(t.Columns, col)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after JSON_TABLE columns")
	}
	if !nested && p.IsPostgreSQL() {
		if err = p.jsonBehaviors("JSON_TABLE", &t.JSONClauses); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (p *Parser) jsonTablePath() (ast.Expression, error) {
	if !p.isStringLiteral() && !(p.isMySQLFamily() && p.isType(models.TokenTypeDoubleQuotedString)) {
		return nil, p.expectedError("JSON path literal")
	}
	return p.parsePrimaryExpression()
}

// jsonTableColumnNode keeps a column and its name in one allocation.
type jsonTableColumnNode struct {
	column ast.JSONTableColumn
	name   ast.Ident
}

func (p *Parser) parseJSONTableColumn() (*ast.JSONTableColumn, error) {
	b := &jsonTableColumnNode{}
	c := &b.column
	var err error
	if p.takeWords("NESTED") {
		c.NestedPath = p.takeWords("PATH")
		if c.Path, err = p.jsonTablePath(); err != nil {
			return nil, err
		}
		if c.Nested, err = p.parseJSONTable(true); err != nil {
			return nil, err
		}
		return c, nil
	}
	if !p.isWordToken() {
		return nil, p.expectedError("JSON_TABLE column name")
	}
	b.name = ast.Ident{Name: p.currentToken.Token.Value, Quote: p.aliasNameQuote()}
	c.Name = &b.name
	if c.Name.Quote == 0 && equalsUpper(c.Name.Name, "NESTED") {
		c.Name.Quote = ast.QuotedName('"') // bare, NESTED PATH
	}
	p.advance()
	if p.takeWords("FOR", "ORDINALITY") {
		c.Ordinality = true
		return c, nil
	}
	if !p.IsOracle() || p.oracleJSONColumnType() {
		if c.Type, err = p.parseColumnType(); err != nil {
			return nil, err
		}
	}
	kind := "JSON_VALUE"
	if p.takeWords("EXISTS") {
		c.Exists = true
		kind = "JSON_EXISTS"
	} else if !p.isMySQLFamily() {
		if p.isWord("FORMAT") {
			format, err := p.parseJSONFormat(nil)
			if err != nil {
				return nil, err
			}
			c.Options.Tail = append(c.Options.Tail, format)
			kind = "JSON_QUERY"
		}
		if !p.IsPostgreSQL() && kind == "JSON_QUERY" {
			p.jsonWrapperQuotes(&c.Options)
			if len(c.Options.Tail) > 0 {
				kind = "JSON_QUERY"
			}
		}
	}
	if p.takeWords("PATH") {
		if c.Path, err = p.jsonTablePath(); err != nil {
			return nil, err
		}
	} else if p.isMySQLFamily() {
		return nil, p.expectedError("PATH in JSON_TABLE column")
	}
	if p.IsPostgreSQL() && !c.Exists {
		// PostgreSQL writes the wrapper and quotes behavior after the path.
		p.jsonWrapperQuotes(&c.Handlers)
		if len(c.Handlers.Tail) > 0 {
			kind = "JSON_QUERY"
		}
	}
	if !c.Exists || !p.isMySQLFamily() {
		if err = p.jsonBehaviors(kind, &c.Handlers); err != nil {
			return nil, err
		}
		// JSON_TABLE historically canonicalizes Oracle q-quoted defaults to
		// ordinary string literals. The tokenizer has already decoded the text.
		if p.IsOracle() {
			for _, a := range c.Handlers.Tail {
				if b, ok := a.(*ast.JSONBehavior); ok {
					if v, ok := b.Default.(*ast.LiteralValue); ok && v.DialectExtras().Prefix == "q" {
						v.EnsureExtras().Prefix = ""
					}
				}
			}
		}
	}
	return c, nil
}

func (p *Parser) oracleJSONColumnType() bool {
	if p.isAnyType(models.TokenTypeRParen, models.TokenTypeComma) {
		return false
	}
	switch p.wordAt(0) {
	case "PATH", "EXISTS", "FORMAT", "ERROR", "NULL", "DEFAULT":
		return false
	}
	return true
}

// In OPENJSON the collation qualifies the column type, before its path.
func (p *Parser) openJSONCollation(col *ast.OpenJSONColumn) error {
	p.advance()
	if !p.isIdentifier() && !p.isNonReservedKeyword() {
		return p.expectedError("collation name in OPENJSON WITH")
	}
	col.Collation = p.currentToken.Token.Value
	col.CollationQuote = p.currentNameQuote()
	p.advance()
	return nil
}

// Retain AS for PostgreSQL row clauses while preserving the existing
// normalization of a plain JSON_TABLE(... COLUMNS ...) alias.
func (p *Parser) keepJSONAlias(f *ast.FunctionCall) bool {
	if !p.IsPostgreSQL() || len(f.Arguments) != 2 || !equalsUpper(f.Name, "JSON_TABLE") {
		return false
	}
	_, formatted := f.Arguments[0].(*ast.JSONFormat)
	a, ok := f.Arguments[1].(*ast.ClauseArgument)
	return ok && a.Table != nil && (formatted || a.Table.PathName != nil || len(a.Table.Passing) != 0 || len(a.Table.Tail) != 0)
}
