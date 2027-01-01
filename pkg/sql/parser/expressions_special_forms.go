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

// Package parser - expressions_special_forms.go
// Function calls whose arguments are introduced by keywords rather than
// commas (SQL-standard special forms), the GROUP_CONCAT SEPARATOR clause and
// the Oracle KEEP (DENSE_RANK ...) aggregate modifier.

package parser

import (
	"fmt"
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// specialForm identifies a function whose argument list may contain
// keyword-introduced arguments (see ast.KeywordArgument).
type specialForm uint8

const (
	formNone      specialForm = iota
	formSubstring             // SUBSTRING(s FROM a FOR b)
	formPosition              // POSITION(a IN b)
	formTrim                  // TRIM([BOTH|LEADING|TRAILING] [c] FROM s)
	formOverlay               // OVERLAY(s PLACING r FROM a [FOR b])
	formConvert               // CONVERT(x USING charset) (MySQL, MariaDB)
	formParse                 // TRY_PARSE / PARSE (x AS type [USING culture]) (SQL Server)
	formColumnGet             // COLUMN_GET(d, name AS type) (MariaDB)
	formListagg               // LISTAGG(a, sep ON OVERFLOW ...) (Oracle, Snowflake)
	formTreat                 // TREAT(x AS [REF] type) (Oracle)
)

// specialFormOf returns the special form of the function named name, or
// formNone. It is called once per function call, so it compares lengths
// before folding case and never allocates.
func specialFormOf(name string) specialForm {
	switch len(name) {
	case 4:
		if strings.EqualFold(name, "TRIM") {
			return formTrim
		}
	case 5:
		if strings.EqualFold(name, "PARSE") {
			return formParse
		}
		if strings.EqualFold(name, "TREAT") {
			return formTreat
		}
	case 6:
		if strings.EqualFold(name, "SUBSTR") {
			return formSubstring
		}
	case 7:
		switch {
		case strings.EqualFold(name, "OVERLAY"):
			return formOverlay
		case strings.EqualFold(name, "CONVERT"):
			return formConvert
		case strings.EqualFold(name, "LISTAGG"):
			return formListagg
		}
	case 8:
		if strings.EqualFold(name, "POSITION") {
			return formPosition
		}
	case 9:
		switch {
		case strings.EqualFold(name, "SUBSTRING"):
			return formSubstring
		case strings.EqualFold(name, "TRY_PARSE"):
			return formParse
		}
	case 10:
		if strings.EqualFold(name, "COLUMN_GET") || strings.EqualFold(name, "COLUMN_ADD") {
			return formColumnGet
		}
	case 13:
		if strings.EqualFold(name, "COLUMN_CREATE") {
			return formColumnGet
		}
	}
	return formNone
}

// specialFormFor returns the special form of the function named name in the
// current dialect. The forms added after main are gated to the engines that
// take them, so elsewhere the call keeps main's plain argument list:
// TREAT(x AS type) is PostgreSQL and Oracle, and COLUMN_CREATE / COLUMN_ADD
// with typed values (v AS CHAR) are MariaDB's.
func (p *Parser) specialFormFor(name string) specialForm {
	form := specialFormOf(name)
	switch form {
	case formTreat:
		if !p.dialectAllows(dialect.Generic, dialect.PostgreSQL, dialect.Oracle) {
			return formNone
		}
	case formColumnGet:
		// COLUMN_GET keeps main's reading in every dialect.
		if !strings.EqualFold(name, "COLUMN_GET") && !p.dialectAllows(dialect.MariaDB) {
			return formNone
		}
	}
	return form
}

// isWord reports whether the current token is the unquoted word w (any
// case), whatever its token type.
func (p *Parser) isWord(w string) bool {
	return len(p.currentToken.Token.Value) == len(w) && p.isWordAt(w)
}

// isWordAt is isWord past its inline screen (the word must have the same length).
func (p *Parser) isWordAt(w string) bool {
	return p.currentToken.Token.Quote == 0 && !p.isStringLiteral() &&
		len(p.currentToken.Token.Value) == len(w) && strings.EqualFold(p.currentToken.Token.Value, w)
}

// tokenAt returns the token n positions ahead of the current one (0 is the
// current token), or the EOF sentinel past the end of input.
func (p *Parser) tokenAt(n int) models.TokenWithSpan {
	if i := p.currentPos + n; i < len(p.tokens) {
		return p.tokens[i]
	}
	return models.TokenWithSpan{}
}

// parseSpecialFormArgs parses the argument list of a special-form function up
// to (not including) the closing parenthesis. Plain arguments are separated by
// commas as usual; keyword-introduced arguments are returned as
// *ast.KeywordArgument.
func (p *Parser) parseSpecialFormArgs(form specialForm) ([]ast.Expression, error) {
	var args []ast.Expression

	// TRIM(BOTH|LEADING|TRAILING [chars] FROM s)
	if form == formTrim && (p.isWord("BOTH") || p.isWord("LEADING") || p.isWord("TRAILING")) {
		ka := &ast.KeywordArgument{Keyword: strings.ToUpper(p.currentToken.Token.Value), Pos: p.currentLocation()}
		p.advance() // Consume BOTH / LEADING / TRAILING
		if !p.isType(models.TokenTypeFrom) {
			v, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			ka.Value = v
		}
		args = append(args, ka)
		if err := p.parseKeywordArgs(form, &args); err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError("FROM or )")
		}
		return args, nil
	}

	for {
		var arg ast.Expression
		var err error
		if form == formPosition && len(args) == 0 && !p.isClickHouseQuantifierColumn() {
			// POSITION(a IN b): IN is the argument separator, so the first
			// argument is parsed below the comparison level.
			arg, err = p.parseStringConcatExpression()
		} else {
			arg, err = p.parseCallExpression()
		}
		if err != nil {
			return nil, err
		}
		args = append(args, arg)

		if err := p.parseKeywordArgs(form, &args); err != nil {
			return nil, err
		}
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume ,
			if p.duckDB() && p.isType(models.TokenTypeRParen) {
				return args, nil // substring(s, 2,)
			}
			continue
		}
		if p.isType(models.TokenTypeRParen) {
			return args, nil
		}
		return nil, p.expectedError(", or )")
	}
}

// parseKeywordArgs consumes the keyword-introduced arguments form allows at
// the current position and appends them to args.
func (p *Parser) parseKeywordArgs(form specialForm, args *[]ast.Expression) error {
	for {
		pos := p.currentLocation()
		var kw string
		switch form {
		case formSubstring, formOverlay:
			switch {
			case p.isType(models.TokenTypeFrom):
				kw = "FROM"
			case p.isType(models.TokenTypeFor):
				kw = "FOR"
			case form == formOverlay && p.isWord("PLACING"):
				kw = "PLACING"
			case form == formSubstring && p.isWord("SIMILAR") && p.dialectAllows(dialect.Generic, dialect.PostgreSQL):
				// SUBSTRING(s SIMILAR pattern ESCAPE esc), PostgreSQL only.
				kw = "SIMILAR"
			case form == formSubstring && p.isWord("ESCAPE") && p.dialectAllows(dialect.Generic, dialect.PostgreSQL):
				kw = "ESCAPE"
			}
		case formTrim:
			if p.isType(models.TokenTypeFrom) {
				kw = "FROM"
			}
		case formPosition:
			if p.isType(models.TokenTypeIn) {
				kw = "IN"
			}
		case formConvert:
			if p.isType(models.TokenTypeUsing) {
				p.advance() // Consume USING
				if !p.isIdentifier() && !p.isType(models.TokenTypeKeyword) {
					return p.expectedError("character set name after USING")
				}
				*args = append(*args, &ast.KeywordArgument{Keyword: "USING", TypeName: p.currentToken.Token.Value, Pos: pos})
				p.advance() // Consume charset
				continue
			}
		case formParse, formColumnGet, formTreat:
			if p.isType(models.TokenTypeAs) {
				p.advance() // Consume AS
				keyword := "AS"
				if form == formTreat && p.isWord("REF") && p.peekToken().Token.Type != models.TokenTypeRParen &&
					p.dialectAllows(dialect.Generic, dialect.Oracle) {
					keyword = "AS REF" // TREAT(x AS REF type)
					p.advance()
				}
				typ, err := p.parseDataType()
				if err != nil {
					return err
				}
				*args = append(*args, &ast.KeywordArgument{Keyword: keyword, TypeName: typ, Pos: pos})
				continue
			}
			if form == formParse && p.isType(models.TokenTypeUsing) {
				kw = "USING"
			}
		case formListagg:
			if done, err := p.parseListaggOverflow(args); done || err != nil {
				return err
			}
		}
		if kw == "" {
			return nil
		}
		p.advance() // Consume the keyword
		v, err := p.parseExpression()
		if err != nil {
			return err
		}
		*args = append(*args, &ast.KeywordArgument{Keyword: kw, Value: v, Pos: pos})
	}
}

// parseListaggOverflow parses the LISTAGG overflow clause
//
//	ON OVERFLOW ERROR
//	ON OVERFLOW TRUNCATE ['filler'] [WITH COUNT | WITHOUT COUNT]
//
// when the current token starts it. It always reports done, since nothing
// may follow the clause inside the argument list.
func (p *Parser) parseListaggOverflow(args *[]ast.Expression) (bool, error) {
	if !p.isType(models.TokenTypeOn) || !strings.EqualFold(p.peekToken().Token.Value, "OVERFLOW") {
		return true, nil
	}
	pos := p.currentLocation()
	p.advance() // Consume ON
	p.advance() // Consume OVERFLOW
	switch {
	case p.isWord("ERROR"):
		p.advance()
		*args = append(*args, &ast.KeywordArgument{Keyword: "ON OVERFLOW ERROR", Pos: pos})
		return true, nil
	case p.isWord("TRUNCATE"):
		p.advance()
	default:
		return true, p.expectedError("ERROR or TRUNCATE after ON OVERFLOW")
	}
	ka := &ast.KeywordArgument{Keyword: "ON OVERFLOW TRUNCATE", Pos: pos}
	if !p.isType(models.TokenTypeRParen) && !p.isType(models.TokenTypeWith) && !p.isWord("WITHOUT") {
		v, err := p.parseExpression()
		if err != nil {
			return true, err
		}
		ka.Value = v
	}
	*args = append(*args, ka)
	if p.isType(models.TokenTypeWith) || p.isWord("WITHOUT") {
		countPos := p.currentLocation()
		kw := "WITH COUNT"
		if p.isWord("WITHOUT") {
			kw = "WITHOUT COUNT"
		}
		p.advance() // Consume WITH / WITHOUT
		if !p.isWord("COUNT") {
			return true, p.expectedError("COUNT")
		}
		p.advance() // Consume COUNT
		*args = append(*args, &ast.KeywordArgument{Keyword: kw, Pos: countPos})
	}
	return true, nil
}

// parseKeepClause parses the Oracle aggregate modifier
// KEEP (DENSE_RANK FIRST|LAST ORDER BY ...). The current token is KEEP.
func (p *Parser) parseKeepClause() (*ast.KeepClause, error) {
	p.advance() // Consume KEEP
	p.advance() // Consume (
	p.advance() // Consume DENSE_RANK
	keep := &ast.KeepClause{}
	switch {
	case p.isType(models.TokenTypeFirst):
	case p.isType(models.TokenTypeLast):
		keep.Last = true
	default:
		return nil, p.expectedError("FIRST or LAST after DENSE_RANK")
	}
	p.advance() // Consume FIRST / LAST
	if !p.isType(models.TokenTypeOrder) {
		return nil, p.expectedError("ORDER BY in KEEP")
	}
	p.advance() // Consume ORDER
	if !p.isType(models.TokenTypeBy) {
		return nil, p.expectedError("BY after ORDER")
	}
	p.advance() // Consume BY
	orderBy, err := p.parseOrderByItems()
	if err != nil {
		return nil, err
	}
	keep.OrderBy = orderBy
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after KEEP ORDER BY")
	}
	p.advance() // Consume )
	return keep, nil
}

// isKeepClause reports whether the current token starts an Oracle
// KEEP (DENSE_RANK ...) clause.
func (p *Parser) isKeepClause() bool {
	return len(p.currentToken.Token.Value) == len("KEEP") && p.isKeepClauseAt()
}

// isKeepClauseAt is isKeepClause past its inline screen (isWord("KEEP") needs a four-byte word).
func (p *Parser) isKeepClauseAt() bool {
	return p.isWord("KEEP") && p.peekToken().Token.Type == models.TokenTypeLParen &&
		strings.EqualFold(p.tokenAt(2).Token.Value, "DENSE_RANK")
}

// parseOrderByItems parses a comma-separated list of ORDER BY items
// (expr [ASC|DESC] [NULLS FIRST|LAST]) after ORDER BY.
func (p *Parser) parseOrderByItems() ([]ast.OrderByExpression, error) {
	var items []ast.OrderByExpression
	for {
		expr, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		item := ast.OrderByExpression{Expression: expr, Ascending: true}
		if p.isType(models.TokenTypeAsc) {
			item.ExplicitAsc = p.duckDB()
			p.advance()
		} else if p.isType(models.TokenTypeDesc) {
			item.Ascending = false
			p.advance()
		}
		nullsFirst, err := p.parseNullsClause()
		if err != nil {
			return nil, err
		}
		item.NullsFirst = nullsFirst
		items = append(items, item)
		if !p.isType(models.TokenTypeComma) {
			return items, nil
		}
		p.advance() // Consume ,
	}
}

// parseCastTypeString parses the rest of the ClickHouse form
// CAST(expr, 'Type'); the current token is the comma.
func (p *Parser) parseCastTypeString(expr ast.Expression) (*ast.CastExpression, error) {
	p.advance() // Consume ,
	if !p.isStringLiteral() {
		return nil, p.expectedError("type name string")
	}
	typ := p.currentToken.Token.Value
	p.advance() // Consume the type string
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance() // Consume )
	return &ast.CastExpression{Expr: expr, Type: typ, TypeAsString: true}, nil
}

// parseNestedBracketArray parses a nested bracket row of a multi-dimensional
// array constructor, ARRAY[[1, 2], [3, 4]], one recursion level deeper.
func (p *Parser) parseNestedBracketArray() (ast.Expression, error) {
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	return p.parseBracketArrayLiteral()
}

// isCastTypeModifierWord reports whether w continues a multi-word data type
// inside CAST(... AS type): DOUBLE PRECISION, CHARACTER VARYING,
// TIMESTAMP WITH[OUT] TIME ZONE, SIGNED/UNSIGNED [INTEGER]. The renderer
// writes these words unquoted (see ast typeModifierWords).
func isCastTypeModifierWord(w string) bool {
	switch strings.ToUpper(w) {
	case "PRECISION", "VARYING", "WITH", "WITHOUT", "LOCAL", "TIME", "ZONE",
		"UNSIGNED", "SIGNED", "ZEROFILL", "INTEGER", "INT":
		return true
	}
	return false
}

// parseCastTypeSuffix appends the later words of a multi-word type and any
// array suffixes ([] or [n]) to dataType.
func (p *Parser) parseCastTypeSuffix(dataType string) (string, error) {
	for p.currentToken.Token.Quote == 0 && !p.isStringLiteral() &&
		(p.isType(models.TokenTypeIdentifier) || p.isType(models.TokenTypeKeyword) ||
			p.isType(models.TokenTypeWith) || p.isType(models.TokenTypeInt) ||
			p.isType(models.TokenTypeInteger)) &&
		isCastTypeModifierWord(p.currentToken.Token.Value) {
		dataType += " " + p.currentToken.Token.Value
		p.advance()
		// CHARACTER VARYING(255)
		if p.isType(models.TokenTypeLParen) && p.peekToken().Token.Type == models.TokenTypeNumber &&
			p.tokenAt(2).Token.Type == models.TokenTypeRParen {
			dataType += "(" + p.peekToken().Token.Value + ")"
			p.advance()
			p.advance()
			p.advance()
		}
	}
	for p.isType(models.TokenTypeLBracket) {
		p.advance() // Consume [
		dim := ""
		if p.isType(models.TokenTypeNumber) {
			dim = p.currentToken.Token.Value
			p.advance()
		}
		if !p.isType(models.TokenTypeRBracket) {
			return "", p.expectedError("]")
		}
		p.advance() // Consume ]
		dataType += "[" + dim + "]"
	}
	return dataType, nil
}

// parseSeparatorLiteral parses the string literal after GROUP_CONCAT's
// SEPARATOR keyword; MySQL and MariaDB accept only a string literal there.
func (p *Parser) parseSeparatorLiteral() (*ast.LiteralValue, error) {
	if !p.isStringLiteral() {
		return nil, p.expectedError("string literal after SEPARATOR")
	}
	text := p.currentToken.Token.Value
	p.advance()
	lit := p.newStringLiteral(text)
	return lit, nil
}

// hasJSONTail reports whether funcName is a SQL/JSON function whose
// arguments may be followed by clauses (RETURNING, WRAPPER, ON EMPTY, ...)
// before the closing parenthesis. It looks at the name length first and is
// only consulted where an argument list would otherwise be a syntax error.
func hasJSONTail(funcName string) bool {
	switch len(funcName) {
	case 10:
		return equalsUpper(funcName, "JSON_VALUE") || equalsUpper(funcName, "JSON_QUERY")
	case 11:
		return equalsUpper(funcName, "JSON_EXISTS")
	case 13:
		return equalsUpper(funcName, "JSON_ARRAYAGG")
	case 14:
		return equalsUpper(funcName, "JSON_OBJECTAGG") || equalsUpper(funcName, "JSON_SERIALIZE") ||
			equalsUpper(funcName, "JSON_TRANSFORM")
	}
	return false
}

// jsonTailAllowed reports whether the SQL/JSON clauses of funcName (see
// hasJSONTail) are read in the current dialect. Checked against the engines:
// PostgreSQL 17 and Oracle take them; MySQL takes only JSON_VALUE's
// RETURNING <cast type> and ON EMPTY / ON ERROR handlers; MariaDB, SQL
// Server, SQLite and ClickHouse reject them, and Snowflake, BigQuery and
// Redshift have no such clauses. JSON_TRANSFORM is Oracle's alone.
func (p *Parser) jsonTailAllowed(funcName string) bool {
	// Every one of these functions starts with J.
	if funcName == "" || funcName[0]|0x20 != 'j' {
		return false
	}
	return p.jsonFunctionTailAllowed(funcName)
}

func (p *Parser) jsonFunctionTailAllowed(funcName string) bool {
	if p.IsPostgreSQL() && postgresConstructor(funcName) {
		return true
	}
	if equalsUpper(funcName, "JSON_OBJECT") || equalsUpper(funcName, "JSON_ARRAY") {
		return p.IsOracle() || p.IsSQLServer() && p.sqlServerJSONNullClause()
	}
	if !hasJSONTail(funcName) {
		return false
	}
	switch p.dialectTyped {
	case dialect.Unknown, dialect.Generic, dialect.Oracle:
		return true
	case dialect.PostgreSQL:
		return !equalsUpper(funcName, "JSON_TRANSFORM")
	case dialect.MySQL:
		return equalsUpper(funcName, "JSON_VALUE")
	}
	return false
}

// mysqlJSONValueTypes are the cast types MySQL accepts after RETURNING in
// JSON_VALUE (the CAST target types); INT or VARCHAR(10) are syntax errors.
var mysqlJSONValueTypes = [...]string{"SIGNED", "UNSIGNED", "CHAR", "NCHAR", "BINARY", "DECIMAL", "DEC",
	"FLOAT", "DOUBLE", "REAL", "DATE", "TIME", "DATETIME", "YEAR", "JSON"}

// isMySQLJSONValueType reports whether typ, as parseDataType returned it, is
// a MySQL cast type.
func isMySQLJSONValueType(typ string) bool {
	word := typ
	if i := strings.IndexAny(word, " ("); i >= 0 {
		word = word[:i]
	}
	for _, w := range mysqlJSONValueTypes {
		if strings.EqualFold(word, w) {
			return true
		}
	}
	return false
}

// isJSONTailStart reports whether the current token starts a SQL/JSON
// function clause: RETURNING type, [WITH|WITHOUT] [CONDITIONAL|UNCONDITIONAL]
// [ARRAY] WRAPPER, WITH|WITHOUT UNIQUE KEYS, <action> ON EMPTY|ERROR|NULL,
// PRETTY, ASCII, TRUNCATE, STRICT or FORMAT JSON.
func (p *Parser) isJSONTailStart() bool {
	if p.IsSQLServer() {
		return p.sqlServerJSONNullClause()
	}
	t := p.currentToken.Token
	if t.Quote != 0 || p.isStringLiteral() {
		return false
	}
	if p.IsMySQL() {
		// MySQL JSON_VALUE: RETURNING type and the ON EMPTY / ON ERROR
		// handlers (NULL, ERROR, DEFAULT value) only.
		switch {
		case p.isWord("RETURNING"), p.isWord("DEFAULT"):
			return true
		case p.isWord("ERROR"), p.isWord("NULL"):
			return p.onHandlerAhead()
		}
		return false
	}
	switch {
	case p.isWord("RETURNING"), p.isWord("PRETTY"), p.isWord("ASCII"), p.isWord("TRUNCATE"), p.isWord("STRICT"):
		return true
	case p.isWord("FORMAT"):
		return p.peekValueIs(1, "JSON")
	case p.isWord("WITH"), p.isWord("WITHOUT"):
		return p.wrapperClauseLen() > 0 || p.peekValueIs(1, "UNIQUE")
	case p.isWord("ERROR"), p.isWord("NULL"), p.isWord("EMPTY"), p.isWord("ABSENT"),
		p.isWord("TRUE"), p.isWord("FALSE"):
		return p.onHandlerAhead()
	case p.isWord("DEFAULT"):
		return true
	}
	return false
}

// onHandlerAhead reports whether the current action word is followed by
// [ARRAY|OBJECT] ON, as in ERROR ON ERROR or EMPTY ARRAY ON EMPTY.
func (p *Parser) onHandlerAhead() bool {
	i := 1
	if p.isWord("EMPTY") && (p.peekValueIs(1, "ARRAY") || p.peekValueIs(1, "OBJECT")) {
		i = 2
	}
	return p.tokenAt(i).Token.Type == models.TokenTypeOn
}

// wrapperClauseLen returns the number of tokens in the WITH|WITHOUT
// [CONDITIONAL|UNCONDITIONAL] [ARRAY] WRAPPER clause at the current token, or
// 0 when the current tokens are not that clause.
func (p *Parser) wrapperClauseLen() int {
	i := 1
	if w := p.tokenAt(i).Token.Value; strings.EqualFold(w, "CONDITIONAL") || strings.EqualFold(w, "UNCONDITIONAL") {
		i++
	}
	if strings.EqualFold(p.tokenAt(i).Token.Value, "ARRAY") {
		i++
	}
	if strings.EqualFold(p.tokenAt(i).Token.Value, "WRAPPER") {
		return i + 1
	}
	return 0
}

// parseJSONTailInto parses the JSON function clauses (parseJSONTail) and,
// when there are any, stores them as fc's Tail extra.
func (p *Parser) parseJSONTailInto(fc *ast.FunctionCall) error {
	tail, err := p.parseJSONTail()
	if err != nil {
		return err
	}
	if len(tail) > 0 {
		fc.EnsureExtras().Tail = tail
	}
	return nil
}

// parseJSONTail parses the clauses after the arguments of a SQL/JSON function
// (see isJSONTailStart) into keyword arguments. Parsing stops at the first
// token that is not a clause.
func (p *Parser) parseJSONTail() ([]ast.Expression, error) {
	var out []ast.Expression
	for p.isJSONTailStart() {
		pos := p.currentLocation()
		switch {
		case p.isWord("RETURNING"):
			p.advance()
			typePos := p.currentLocation()
			typ, err := p.parseDataType()
			if err != nil {
				return nil, err
			}
			if p.IsMySQL() && !isMySQLJSONValueType(typ) {
				return nil, goerrors.InvalidSyntaxError(
					fmt.Sprintf("MySQL JSON_VALUE RETURNING takes a cast type such as SIGNED, CHAR(n) or DECIMAL, not %s", typ),
					typePos, "")
			}
			out = append(out, &ast.KeywordArgument{Keyword: "RETURNING", TypeName: typ, Pos: pos})
		case p.isWord("FORMAT"):
			p.advance()
			p.advance()
			out = append(out, &ast.KeywordArgument{Keyword: "FORMAT JSON", Pos: pos})
		case p.isWord("WITH") || p.isWord("WITHOUT"):
			kw := strings.ToUpper(p.currentToken.Token.Value)
			if n := p.wrapperClauseLen(); n > 0 {
				for i := 1; i < n; i++ {
					kw += " " + strings.ToUpper(p.tokenAt(i).Token.Value)
				}
				for i := 0; i < n; i++ {
					p.advance()
				}
			} else {
				p.advance() // WITH / WITHOUT
				p.advance() // UNIQUE
				kw += " UNIQUE"
				if p.isWord("KEYS") {
					p.advance()
				}
				kw += " KEYS"
			}
			out = append(out, &ast.KeywordArgument{Keyword: kw, Pos: pos})
		case p.isWord("DEFAULT"):
			p.advance()
			v, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			out = append(out, &ast.KeywordArgument{Keyword: "DEFAULT", Value: v, Pos: pos})
			if err := p.parseOnTarget(&out); err != nil {
				return nil, err
			}
		case p.isWord("ERROR"), p.isWord("NULL"), p.isWord("EMPTY"), p.isWord("ABSENT"),
			p.isWord("TRUE"), p.isWord("FALSE"):
			kw := strings.ToUpper(p.currentToken.Token.Value)
			p.advance()
			if kw == "EMPTY" && (p.isWord("ARRAY") || p.isWord("OBJECT")) {
				kw += " " + strings.ToUpper(p.currentToken.Token.Value)
				p.advance()
			}
			out = append(out, &ast.KeywordArgument{Keyword: kw, Pos: pos})
			if err := p.parseOnTarget(&out); err != nil {
				return nil, err
			}
		default: // PRETTY, ASCII, TRUNCATE, STRICT
			kw := strings.ToUpper(p.currentToken.Token.Value)
			p.advance()
			out = append(out, &ast.KeywordArgument{Keyword: kw, Pos: pos})
		}
	}
	return out, nil
}

// parseOnTarget parses ON EMPTY | ON ERROR | ON NULL after a handler action
// and appends it.
func (p *Parser) parseOnTarget(out *[]ast.Expression) error {
	pos := p.currentLocation()
	if !p.isType(models.TokenTypeOn) {
		return p.expectedError("ON after the JSON handler")
	}
	p.advance() // Consume ON
	for _, w := range [...]string{"EMPTY", "ERROR", "NULL"} {
		if p.isWord(w) {
			p.advance()
			*out = append(*out, &ast.KeywordArgument{Keyword: "ON " + w, Pos: pos})
			return nil
		}
	}
	return p.expectedError("EMPTY, ERROR or NULL after ON")
}

// jsonTransformOps are the operation words of Oracle JSON_TRANSFORM.
var jsonTransformOps = [...]string{"SET", "REMOVE", "INSERT", "REPLACE", "APPEND", "PREPEND", "RENAME", "KEEP", "INTERSECT", "UNION"}

// isJSONTransformOp reports whether the current token starts a JSON_TRANSFORM
// operation (SET path = value, REMOVE path, ...).
func (p *Parser) isJSONTransformOp() bool {
	for _, w := range jsonTransformOps {
		if p.isWord(w) {
			next := p.peekToken().Token.Type
			return next != models.TokenTypeComma && next != models.TokenTypeRParen
		}
	}
	return false
}

// pushJSONTransformOp parses one JSON_TRANSFORM operation and pushes it, then
// the operations parseJSONTransformOp split off it, onto the scratch stack,
// in that order. It returns the operation. Nothing is pushed on error. It is
// a separate function so that the slice of split-off operations does not
// take room in parseFunctionCall's frame, which every nested call repeats.
// JSON_TRANSFORM takes no "arg AS name" and no clause argument, so
// parseFunctionCall has nothing to do between parsing and pushing.
func (p *Parser) pushJSONTransformOp() (ast.Expression, error) {
	arg, rest, err := p.parseJSONTransformOp()
	if err != nil {
		return nil, err
	}
	p.exprPushOutOfLine(arg)
	for _, r := range rest {
		p.exprPushOutOfLine(r)
	}
	return arg, nil
}

// parseJSONTransformOp parses one JSON_TRANSFORM operation, such as
// SET '$.a' = 1 IGNORE ON MISSING or REMOVE '$.b'. The first result is the
// operation, a comma-introduced keyword argument; the rest are its clauses
// (RENAME ... WITH name, FORMAT JSON, handlers such as IGNORE ON MISSING),
// which follow it in the argument list without a comma.
func (p *Parser) parseJSONTransformOp() (ast.Expression, []ast.Expression, error) {
	pos := p.currentLocation()
	kw := strings.ToUpper(p.currentToken.Token.Value)
	p.advance()
	v, err := p.parseExpression()
	if err != nil {
		return nil, nil, err
	}
	op := &ast.KeywordArgument{Keyword: kw, Value: v, Comma: true, Pos: pos}
	var rest []ast.Expression
	for {
		cpos := p.currentLocation()
		switch {
		case p.isType(models.TokenTypeWith) && kw == "RENAME":
			p.advance()
			name, err := p.parseExpression()
			if err != nil {
				return nil, nil, err
			}
			rest = append(rest, &ast.KeywordArgument{Keyword: "WITH", Value: name, Pos: cpos})
		case p.isWord("FORMAT") && p.peekValueIs(1, "JSON"):
			p.advance()
			p.advance()
			rest = append(rest, &ast.KeywordArgument{Keyword: "FORMAT JSON", Pos: cpos})
		case p.isJSONTransformHandler():
			h := strings.ToUpper(p.currentToken.Token.Value)
			p.advance() // action
			p.advance() // ON
			h += " ON " + strings.ToUpper(p.currentToken.Token.Value)
			p.advance() // MISSING / EXISTING / NULL
			rest = append(rest, &ast.KeywordArgument{Keyword: h, Pos: cpos})
		default:
			return op, rest, nil
		}
	}
}

// isJSONTransformHandler reports whether the current tokens are a
// JSON_TRANSFORM handler: IGNORE|ERROR|CREATE|REPLACE|REMOVE|NULL ON
// MISSING|EXISTING|NULL.
func (p *Parser) isJSONTransformHandler() bool {
	if p.tokenAt(1).Token.Type != models.TokenTypeOn {
		return false
	}
	ok := false
	for _, w := range [...]string{"IGNORE", "ERROR", "CREATE", "REPLACE", "REMOVE", "NULL"} {
		if p.isWord(w) {
			ok = true
		}
	}
	if !ok {
		return false
	}
	t := p.tokenAt(2).Token.Value
	return strings.EqualFold(t, "MISSING") || strings.EqualFold(t, "EXISTING") || strings.EqualFold(t, "NULL")
}
