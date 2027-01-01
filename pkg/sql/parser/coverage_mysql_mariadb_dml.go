// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) mysqlMariaDBSingularValue() bool {
	return len(p.currentToken.Token.Value) == len("VALUE") && p.dialectTyped.IsMySQLFamily() && p.isUnquotedWord("VALUE")
}

func (p *Parser) isInsertQualifiedColumn() bool {
	switch p.peekTypeAt(1) {
	case models.TokenTypePeriod:
		return p.IsPostgreSQL() || p.dialectTyped.IsMySQLFamily() || p.dialectTyped == dialect.ClickHouse
	case models.TokenTypeLBracket:
		return p.IsPostgreSQL()
	}
	return false
}

// parseInsertSetList reads one row's SET assignments in INSERT or REPLACE.
func (p *Parser) parseInsertSetList() ([]ast.Expression, []ast.Expression, []bool, error) {
	var columns, row []ast.Expression
	var colons []bool
	for {
		if !p.isWordToken() {
			return nil, nil, nil, p.expectedError("column name")
		}
		if p.peekTypeAt(1) == models.TokenTypePeriod && p.dialectTyped.IsMySQLFamily() {
			column, err := p.parseAssignmentColumn()
			if err != nil {
				return nil, nil, nil, err
			}
			columns = append(columns, column)
		} else {
			columns = append(columns, p.currentColumnIdent())
			p.advance()
		}
		switch {
		case p.isType(models.TokenTypeAssignment) && p.dialectTyped.IsMySQLFamily():
			for len(colons) < len(columns)-1 {
				colons = append(colons, false)
			}
			colons = append(colons, true)
		case p.isType(models.TokenTypeEq):
		default:
			return nil, nil, nil, p.expectedError("=")
		}
		p.advance()
		expr, err := p.parseDMLValue()
		if err != nil {
			return nil, nil, nil, err
		}
		row = append(row, expr)
		if !p.matchType(models.TokenTypeComma) {
			return columns, row, colons, nil
		}
	}
}

func (p *Parser) mysqlMariaDBReplaceModifier() string {
	if !p.dialectTyped.IsMySQLFamily() {
		return ""
	}
	switch p.peekTypeAt(1) {
	case models.TokenTypePeriod, models.TokenTypeLParen, models.TokenTypeValues, models.TokenTypeSet, models.TokenTypeSelect, models.TokenTypeWith:
		return ""
	}
	if p.peekValueIs(1, "VALUE") {
		return ""
	}
	switch word := p.wordAt(0); word {
	case "LOW_PRIORITY", "DELAYED":
		p.advance()
		return word
	}
	return ""
}

func (p *Parser) parseMySQLMariaDBDeleteTargets(stmt *ast.DeleteStatement, q *dmlTargetQuotes, x *ast.DMLTargetFields) error {
	if p.dialectTyped.IsMySQLFamily() && p.mysqlMariaDBDeleteStarAhead() {
		return p.mysqlMariaDBDeleteStarTargets(stmt, q, x)
	}
	_, err := p.parseDMLTargets(&stmt.TableName, &stmt.Alias, q, x, p.isMySQLFamily(), nil)
	return err
}

// mysqlMariaDBDeleteStarAhead looks through only the target list. If it
// has no .* suffix, the ordinary DELETE path still handles the names.
func (p *Parser) mysqlMariaDBDeleteStarAhead() bool {
	i := p.currentPos + 1
	for i < len(p.tokens) {
		switch p.tokens[i].Token.Type {
		case models.TokenTypePeriod:
			if p.mysqlMariaDBStarAt(i + 1) {
				return true
			}
		case models.TokenTypeComma:
		default:
			return false
		}
		i += 2
	}
	return false
}

func (p *Parser) mysqlMariaDBStarAt(i int) bool {
	t := p.tokenAt(i - p.currentPos).Token.Type
	return t == models.TokenTypeAsterisk || t == models.TokenTypeMul
}

func (p *Parser) mysqlMariaDBDeleteStarTargets(stmt *ast.DeleteStatement, q *dmlTargetQuotes, x *ast.DMLTargetFields) error {
	targets := &ast.MySQLDMLTargets{}
	x.MySQL = targets
	for idx := 0; ; idx++ {
		from, noted := p.currentPos, p.hasLostDelimiter
		ref, star, err := p.mysqlMariaDBDeleteTargetName()
		if err != nil {
			return err
		}
		if p.hasLostDelimiter != noted {
			to := p.currentPos
			if star {
				p.seek(to - 2)
			}
			ref.SetNameDots(p.recoverNameDots(from))
			if star {
				p.seek(to)
			}
		}
		targets.Stars = append(targets.Stars, star)
		if idx == 0 {
			stmt.TableName, *q.name, q.dots = ref.Name, ref.NameQuote, ref.NameDots()
		} else {
			x.Tables = append(x.Tables, ref)
		}
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	end := models.TokenTypeUsing
	if stmt.NoFrom {
		end = models.TokenTypeFrom
	}
	if !p.isType(end) {
		return p.expectedError(end.String() + " after DELETE targets")
	}
	return nil
}

func (p *Parser) mysqlMariaDBDeleteTargetName() (ast.TableReference, bool, error) {
	var ref ast.TableReference
	tokens := p.tokens
	end := p.currentPos + 1
	for end < len(tokens) && tokens[end].Token.Type == models.TokenTypePeriod && !p.mysqlMariaDBStarAt(end+1) {
		end += 2
	}
	star := end < len(tokens) && tokens[end].Token.Type == models.TokenTypePeriod && p.mysqlMariaDBStarAt(end+1)
	if star {
		// Read the name through the same rules as any other DELETE target.
		p.tokens = tokens[:end]
	}
	name, quote, err := p.parseTableNameQuoted()
	if star {
		p.tokens = tokens
		if err != nil {
			p.seek(end)
		} else {
			p.seek(end + 2)
		}
	}
	ref.Name, ref.NameQuote = name, quote
	return ref, star, err
}

func (p *Parser) mysqlMariaDBFirstUpdateHints(x *ast.DMLTargetFields) error {
	hints, err := p.mysqlMariaDBUpdateHints()
	if err == nil {
		x.MySQL = &ast.MySQLDMLTargets{IndexHints: hints}
	}
	return err
}

func (p *Parser) mysqlMariaDBUpdateRefHints(ref *ast.TableReference) error {
	hints, err := p.mysqlMariaDBUpdateHints()
	if err == nil {
		tableModifiers(ref).IndexHints = hints
	}
	return err
}

func (p *Parser) mysqlMariaDBUpdateHints() ([]ast.IndexHint, error) {
	var hints []ast.IndexHint
	for {
		hint, err := p.parseIndexHint()
		if err != nil {
			return nil, err
		}
		hints = append(hints, hint)
		if p.isType(models.TokenTypeComma) && p.peekIsIndexHintStart() {
			p.advance()
		}
		if !p.isIndexHintStart() {
			return hints, nil
		}
	}
}

func (p *Parser) mysqlMariaDBIndexHintNames(hint ast.IndexHint) (ast.IndexHint, error) {
	p.advance() // (
	// Most hints name one or two indexes: keep their names and delimiters in
	// one allocation. NameQuotes stays nil when no name needs its delimiters.
	b := &struct {
		names  [2]string
		quotes [2]ast.NameQuote
	}{}
	hint.Names = b.names[:0]
	for {
		if !p.isWordToken() {
			return hint, p.expectedError("index name")
		}
		if q := p.currentNameQuote(); q != 0 || hint.NameQuotes != nil {
			if hint.NameQuotes == nil {
				hint.NameQuotes = b.quotes[:0]
			}
			hint.NameQuotes = nameQuoteList(hint.NameQuotes, len(hint.Names), q)
		}
		hint.Names = append(hint.Names, p.currentToken.Token.Value)
		p.advance()
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return hint, p.expectedError(")")
	}
	return hint, nil
}
