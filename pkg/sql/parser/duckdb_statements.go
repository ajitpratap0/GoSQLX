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

	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// parseDuckDBStatement parses the statements that DuckDB does not share with
// the other dialects, among them the utility statements whose text is kept as
// written. ok is false when the current token starts none of them.
func (p *Parser) parseDuckDBStatement() (stmt ast.Statement, ok bool, err error) {
	next := p.peekToken().Token
	switch p.currentToken.Token.Type {
	case models.TokenTypeSelect, models.TokenTypeWith, models.TokenTypeInsert, models.TokenTypeCreate, models.TokenTypeLParen:
		return nil, false, nil
	case models.TokenTypeUpdate:
		// UPDATE EXTENSIONS [(name, ...)]
		if equalsUpper(next.Value, "EXTENSIONS") && next.Quote == 0 {
			switch p.peekTypeAt(2) {
			case models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeLParen:
				return p.parseVerbatimStatement("UPDATE EXTENSIONS")
			}
		}
		return nil, false, nil
	}
	if p.currentToken.Token.Quote != 0 {
		return nil, false, nil
	}
	word := strings.ToUpper(p.currentToken.Token.Value)
	bare := next.Type == models.TokenTypeEOF || next.Type == models.TokenTypeSemicolon
	switch word {
	case "DESCRIBE", "DESC", "SUMMARIZE", "SHOW", "COPY", "PRAGMA", "ATTACH", "DETACH", "INSTALL", "LOAD",
		"PREPARE", "EXECUTE", "DEALLOCATE", "COMMENT", "CALL", "RESET", "CONNECT":
		if word == "DESCRIBE" || word == "DESC" {
			if err := p.rejectDescribeSettings(); err != nil {
				return nil, true, err
			}
		}
		if bare && word != "DESCRIBE" && word != "SHOW" {
			p.advance()
			return nil, true, p.expectedError("arguments after " + word)
		}
		if (word == "DESCRIBE" || word == "SUMMARIZE" || word == "SHOW" || word == "DESC") &&
			next.Type == models.TokenTypeIdentifier && p.peekTypeAt(2) == models.TokenTypeLParen {
			p.advance() // DESCRIBE takes a table or a query, not a table function
			p.advance()
			return nil, true, p.expectedError("end of statement")
		}
		return p.parseVerbatimStatement(word)
	case "ANALYZE", "VACUUM", "CHECKPOINT", "DISCONNECT":
		return p.parseVerbatimStatement(word)
	case "EXPORT", "IMPORT":
		if equalsUpper(next.Value, "DATABASE") {
			return p.parseVerbatimStatement(word)
		}
	case "FORCE":
		if equalsUpper(next.Value, "CHECKPOINT") || equalsUpper(next.Value, "INSTALL") {
			return p.parseVerbatimStatement(word)
		}
	case "EXPLAIN":
		stmt, err = p.parseDuckDBExplain()
		return stmt, true, err
	case "SET":
		return p.parseSetStatement()
	case "USE":
		return p.parseUseStatement()
	case "FROM", "TABLE", "PIVOT", "UNPIVOT", "PIVOT_WIDER", "PIVOT_LONGER":
		if p.isDuckDBQueryWord() {
			stmt, err = p.parseDuckDBQuery()
			return stmt, true, err
		}
	}
	return nil, false, nil
}

// parseDuckDBExplain parses EXPLAIN [ANALYZE] [(option [value], ...)]
// statement. DuckDB has no EXPLAIN table_name.
func (p *Parser) parseDuckDBExplain() (ast.Statement, error) {
	p.advance() // Consume EXPLAIN
	explain := &ast.ExplainStatement{Keyword: "EXPLAIN"}
	var parts []string
	option := func() {
		parts = append(parts, explainTokenText(p.currentToken.Token))
		p.advance()
	}
	if p.isTokenMatch("ANALYZE") {
		option()
	}
	if p.isType(models.TokenTypeLParen) {
		switch word := p.utilityWord(p.currentPos + 1); word {
		case "SELECT", "FROM", "WITH", "VALUES", "TABLE", "PIVOT", "UNPIVOT", "": // a query in parentheses
		default:
			for !p.isType(models.TokenTypeRParen) {
				if p.isType(models.TokenTypeEOF) || p.isType(models.TokenTypeSemicolon) {
					return nil, p.expectedError(")")
				}
				option()
			}
			option()
		}
	}
	explain.Options = joinExplainOptions(parts)
	var err error
	explain.Statement, err = p.parseStatement()
	if err != nil {
		return nil, err
	}
	return explain, nil
}

// isDuckDBName reports whether the current token is an unquoted word that is
// not reserved in DuckDB, so that it can name a table, column or function. The
// tokenizer gives many such words (RANGE, LIST, FIRST) a keyword type.
func (p *Parser) isDuckDBName() bool {
	tok := &p.currentToken.Token
	switch tok.Type {
	case models.TokenTypeExists, models.TokenTypeRow, models.TokenTypeValues, models.TokenTypeGrouping:
		if p.peekTypeAt(1) == models.TokenTypeLParen {
			return false // EXISTS (...), ROW (...): syntax of its own
		}
	}
	return tok.Type != models.TokenTypeIdentifier && !p.isStringLiteral() && tok.Quote == 0 && isBareWord(tok.Value) &&
		!namequote.IsEngineReserved(tok.Value, keywords.DialectDuckDB)
}

// isDuckDBTypeWord reports whether the current token names one of the types
// whose name is a keyword: UNION(...), ROW(...).
func (p *Parser) isDuckDBTypeWord() bool {
	return p.isDuckDBName() ||
		(p.isType(models.TokenTypeUnion) || p.isType(models.TokenTypeRow)) && p.peekTypeAt(1) == models.TokenTypeLParen
}

// isDuckDBAtClause reports whether the current tokens start AT (...).
func (p *Parser) isDuckDBAtClause() bool {
	return p.isUnquotedWord("AT") && p.peekTypeAt(1) == models.TokenTypeLParen
}

// duckDBObjectKind returns the kind of the object that a CREATE or DROP
// statement names when the statement's text is kept as written, or "". The
// current token follows CREATE or DROP.
func (p *Parser) duckDBObjectKind() string {
	for i := 0; ; i++ {
		switch w := p.wordAt(i); w {
		case "OR", "REPLACE", "TEMP", "TEMPORARY", "PERSISTENT", "LOCAL":
		case "MACRO", "FUNCTION": // synonyms
			return p.duckDBMacroKind(w, i)
		case "TYPE", "SECRET", "SEQUENCE", "SCHEMA", "DATABASE", "TRIGGER":
			return w
		default:
			return ""
		}
	}
}

// isDuckDBAlterAction reports whether the current tokens start an ALTER TABLE
// action whose text is kept as written: SET or RESET of table options, SORTED
// BY and PARTITIONED BY, a change of type with USING alone, and any action on
// a field of a struct column (ADD COLUMN s.a INTEGER).
func (p *Parser) isDuckDBAlterAction() bool {
	i := p.currentPos
	switch p.utilityWord(i) {
	case "SET", "RESET":
		next := p.utilityWord(i + 1)
		return next == "SORTED" || next == "PARTITIONED" ||
			i+1 < len(p.tokens) && p.tokens[i+1].Token.Type == models.TokenTypeLParen
	case "ADD", "DROP", "RENAME", "ALTER":
		i++
	default:
		return false
	}
	if p.utilityWord(i) == "COLUMN" {
		i++
	}
	if p.utilityWord(i) == "IF" {
		if i++; p.utilityWord(i) == "NOT" {
			i++
		}
		i++ // EXISTS
	}
	if i+1 >= len(p.tokens) {
		return false
	}
	return p.tokens[i+1].Token.Type == models.TokenTypePeriod ||
		p.utilityWord(i+1) == "TYPE" && p.utilityWord(i+2) == "USING"
}

// parseDuckDBMatchBy parses BY NAME or BY POSITION, which says how INSERT and
// MERGE match the source columns to the target's.
func (p *Parser) parseDuckDBMatchBy() ast.ColumnMatchBy {
	if !p.isType(models.TokenTypeBy) {
		return ast.ColumnMatchDefault
	}
	for _, by := range [...]ast.ColumnMatchBy{ast.ColumnMatchName, ast.ColumnMatchPosition} {
		if p.peekValueIs(1, by.String()) {
			p.advance() // Consume BY
			p.advance() // Consume NAME / POSITION
			return by
		}
	}
	return ast.ColumnMatchDefault
}

// parseDuckDBMergeUsing parses the USING (column, ...) of MERGE, written in
// place of ON.
func (p *Parser) parseDuckDBMergeUsing() ([]*ast.Identifier, error) {
	p.advance() // Consume USING
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after USING")
	}
	var cols []*ast.Identifier
	err := p.parseDuckDBItems(func() error {
		name, err := p.parseDuckDBNameIdent()
		if err == nil {
			cols = append(cols, name)
		}
		return err
	})
	return cols, err
}

// parseDuckDBMergeAction parses the MERGE actions that only DuckDB has:
// UPDATE and INSERT that take every column (UPDATE [BY NAME], UPDATE SET *,
// INSERT [BY NAME] [*]) and ERROR [message]. done is false when the current
// tokens start an ordinary action.
func (p *Parser) parseDuckDBMergeAction(action *ast.MergeAction) (done bool, err error) {
	if p.isTokenMatch("ERROR") {
		action.ActionType = "ERROR"
		p.advance() // Consume ERROR
		if !p.atDuckDBMergeActionEnd() {
			action.DuckDB = &ast.DuckDBMergeAction{}
			action.DuckDB.ErrorMessage, err = p.parseExpression()
		}
		return true, err
	}
	star := func(n int) bool {
		t := p.peekTypeAt(n)
		return t == models.TokenTypeMul || t == models.TokenTypeAsterisk
	}
	switch {
	case p.isType(models.TokenTypeUpdate):
		if p.peekTypeAt(1) == models.TokenTypeSet && !star(2) {
			return false, nil
		}
		action.ActionType = "UPDATE"
	case p.isType(models.TokenTypeInsert):
		switch p.peekTypeAt(1) {
		case models.TokenTypeLParen, models.TokenTypeValues, models.TokenTypeDefault:
			return false, nil
		}
		action.ActionType = "INSERT"
	default:
		return false, nil
	}
	action.DuckDB = &ast.DuckDBMergeAction{AllColumns: true}
	p.advance() // Consume UPDATE / INSERT
	set := p.isType(models.TokenTypeSet)
	if set {
		p.advance() // Consume SET
	} else {
		action.DuckDB.By = p.parseDuckDBMatchBy()
	}
	if star(0) && (set || action.ActionType == "INSERT") {
		p.advance() // Consume *
		action.DuckDB.Star = true
	}
	if !p.atDuckDBMergeActionEnd() {
		return true, p.expectedError("WHEN or end of MERGE action")
	}
	return true, nil
}

func (p *Parser) atDuckDBMergeActionEnd() bool {
	return p.isAnyType(models.TokenTypeWhen, models.TokenTypeSemicolon, models.TokenTypeEOF, models.TokenTypeRParen) ||
		p.isReturningKeyword()
}

// parseDuckDBPivotItems parses the items of a PIVOT or UNPIVOT IN list, up to
// and including its ")". texts holds the source text of each item.
func (p *Parser) parseDuckDBPivotItems() (items []ast.Expression, texts []string, err error) {
	for !p.isType(models.TokenTypeRParen) {
		start := p.currentPos
		item, err := p.parseDuckDBSelectItem()
		if err != nil {
			return nil, nil, err
		}
		items = append(items, item)
		texts = append(texts, p.renderTokenRange(start, p.currentPos))
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume ,
		} else if !p.isType(models.TokenTypeRParen) {
			return nil, nil, p.expectedError(", or ) in IN list")
		}
	}
	if len(items) == 0 {
		return nil, nil, p.expectedError("at least one value in IN list")
	}
	p.advance() // Consume )
	return items, texts, nil
}

// parseDuckDBPivotColumns parses the rest of the PIVOT clause of a FROM item
// after its FOR, up to and including its ")":
//
//	column IN (value [AS name], ...) [column IN (...)] ... [GROUP BY column, ...])
func (p *Parser) parseDuckDBPivotColumns(clause *ast.PivotClause) error {
	for {
		start := p.currentPos
		column, err := p.parseAdditiveExpression()
		if err != nil {
			return err
		}
		pc := ast.PivotColumn{Column: column}
		text := p.renderTokenRange(start, p.currentPos)
		if !p.isType(models.TokenTypeIn) {
			return p.expectedError("IN in PIVOT clause")
		}
		p.advance() // Consume IN
		var texts []string
		if p.isType(models.TokenTypeLParen) {
			p.advance() // Consume (
			pc.InValues, texts, err = p.parseDuckDBPivotItems()
		} else {
			pc.InEnum, err = p.parseDuckDBNameIdent()
		}
		if err != nil {
			return err
		}
		if len(clause.Columns) == 0 {
			clause.PivotColumn, clause.InValues = text, texts
		}
		clause.Columns = append(clause.Columns, pc)
		if p.isType(models.TokenTypeGroup) {
			if clause.GroupBy, err = p.parseGroupByClause(&ast.SelectStatement{}); err != nil {
				return err
			}
			if !p.isType(models.TokenTypeRParen) {
				return p.expectedError(") to close PIVOT clause")
			}
		}
		if p.isType(models.TokenTypeRParen) {
			p.advance() // Consume )
			return nil
		}
	}
}

// isDuckDBUntypedColumn reports whether a column definition ends after its
// name, as in CREATE TABLE t (a, b) AS SELECT 1, 2.
func (p *Parser) isDuckDBUntypedColumn() bool {
	return p.duckDB() && (p.isType(models.TokenTypeComma) || p.isType(models.TokenTypeRParen))
}

// isDuckDBListEnd reports whether the token after a trailing comma ends the
// assignment list instead of naming the next column.
func (p *Parser) isDuckDBListEnd() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeRParen,
		models.TokenTypeWhere, models.TokenTypeFrom, models.TokenTypeWhen:
		return true
	}
	return p.isUnquotedWord("RETURNING")
}
