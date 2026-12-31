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
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) parseSQLServerColumnConstraint(c *ast.ColumnConstraint) (bool, error) {
	switch p.wordAt(0) {
	case "ROWGUIDCOL", "FILESTREAM":
		c.Type = p.wordAt(0)
		p.advance()
	case "COLUMN_SET":
		p.advance()
		if !p.matchType(models.TokenTypeFor) || !p.isUnquotedWord("ALL_SPARSE_COLUMNS") {
			return true, p.expectedError("FOR ALL_SPARSE_COLUMNS after COLUMN_SET")
		}
		p.advance()
		c.Type = "COLUMN_SET"
	case "MASKED":
		c.Type = "MASKED"
		e, err := p.parseSQLServerMask()
		c.Expr = e
		return true, err
	case "INDEX":
		index := &ast.TableConstraint{}
		if err := p.parseSQLServerInlineIndex(index, true); err != nil {
			return true, err
		}
		c.Type, c.Expr = "INDEX", index
	default:
		return false, nil
	}
	return true, nil
}

func (p *Parser) parseSQLServerMask() (ast.Expression, error) {
	p.advance() // MASKED
	if !p.matchType(models.TokenTypeWith) || !p.matchType(models.TokenTypeLParen) ||
		!p.isUnquotedWord("FUNCTION") {
		return nil, p.expectedError("WITH (FUNCTION = 'mask') after MASKED")
	}
	p.advance() // FUNCTION
	if !p.matchType(models.TokenTypeEq) || !p.isStringLiteral() {
		return nil, p.expectedError("= followed by a string literal after FUNCTION")
	}
	expr := p.parseStringLiteralExpr()
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after mask function")
	}
	return expr, nil
}

func (p *Parser) parseSQLServerGeneratedColumn(c *ast.ColumnConstraint) error {
	kind := p.wordAt(0)
	p.advance()
	direction := p.wordAt(0)
	if direction != "START" && direction != "END" {
		return p.expectedError("START or END after " + kind)
	}
	p.advance()
	c.Type = "GENERATED ALWAYS AS " + kind + " " + direction
	if p.isUnquotedWord("HIDDEN") {
		p.advance()
		c.Keyword = "HIDDEN"
	}
	return nil
}

func (p *Parser) sqlServerInlineIndexAhead() bool {
	if !p.isUnquotedWord("INDEX") || !p.isOptionNameToken(1) {
		return false
	}
	if p.peekTypeAt(2) == models.TokenTypeLParen {
		return true
	}
	switch p.wordAt(2) {
	case "UNIQUE", "CLUSTERED", "NONCLUSTERED", "COLUMNSTORE", "HASH":
		return true
	}
	return false
}

// parseSQLServerInlineIndex parses INDEX inside CREATE TABLE, either as a
// table element with its own columns or as an attribute of one column.
func (p *Parser) parseSQLServerInlineIndex(tc *ast.TableConstraint, column bool) error {
	p.advance() // INDEX
	if !p.isOptionNameToken(0) {
		return p.expectedError("inline index name")
	}
	tc.Type = "INDEX"
	tc.IndexName, tc.IndexNameQuote = p.currentToken.Token.Value, p.aliasNameQuote()
	p.advance()
	x := &ast.SQLServerConstraintOptions{InlineIndex: true}
	t := &ast.ConstraintTail{SQLServer: x}
	tc.Tail = t
	if !column && p.matchType(models.TokenTypeUnique) {
		x.Unique = true
	}
	tc.Cluster = p.parseClusterKeyword()
	switch {
	case !column && p.isUnquotedWord("COLUMNSTORE"):
		x.Columnstore = true
		p.advance()
		if tc.Cluster != "CLUSTERED" {
			var err error
			tc.Columns, tc.ColumnQuotes, err = p.parseConstraintColumnListQuoted()
			if err != nil {
				return err
			}
		}
		if p.isUnquotedWord("ORDER") {
			p.advance()
			var err error
			x.OrderColumns, x.OrderQuotes, err = p.parseConstraintColumnListQuoted()
			if err != nil {
				return err
			}
		}
	case p.isUnquotedWord("HASH") && tc.Cluster != "CLUSTERED":
		x.Hash = true
		p.advance()
		if !column {
			var err error
			tc.Columns, tc.ColumnQuotes, err = p.parseConstraintColumnListQuoted()
			if err != nil {
				return err
			}
		}
	case !column:
		if err := p.parseKeyParts(tc); err != nil {
			return err
		}
	}
	if !column && !x.Hash && !x.Columnstore && p.isUnquotedWord("INCLUDE") {
		p.advance()
		var err error
		t.Include, t.IncludeQuotes, err = p.parseConstraintColumnListQuoted()
		if err != nil {
			return err
		}
	}
	if !column && !x.Hash && tc.Cluster != "CLUSTERED" && p.matchType(models.TokenTypeWhere) {
		var err error
		x.Filter, err = p.parseExpression()
		if err != nil {
			return err
		}
	}
	_, err := p.parseSQLServerConstraintTail(t)
	return err
}

func (p *Parser) parseSQLServerHashColumnKey(c *ast.ColumnConstraint) {
	p.advance() // HASH
	c.Tail = &ast.ConstraintTail{SQLServer: &ast.SQLServerConstraintOptions{Hash: true}}
}

func (p *Parser) parseSQLServerHashKey(tc *ast.TableConstraint) error {
	p.advance() // HASH
	tc.Tail = &ast.ConstraintTail{SQLServer: &ast.SQLServerConstraintOptions{Hash: true}}
	var err error
	tc.Columns, tc.ColumnQuotes, err = p.parseConstraintColumnListQuoted()
	return err
}

func (p *Parser) parseSQLServerConnection(tc *ast.TableConstraint) error {
	p.advance() // CONNECTION
	if !p.matchType(models.TokenTypeLParen) {
		return p.expectedError("( after CONNECTION")
	}
	tc.Type = "CONNECTION"
	conn := &ast.SQLServerConnection{}
	tc.Tail = &ast.ConstraintTail{SQLServer: &ast.SQLServerConstraintOptions{Connection: conn}}
	for {
		from, err := p.parseSQLServerObjectName("node table")
		if err != nil {
			return err
		}
		if !p.isUnquotedWord("TO") {
			return p.expectedError("TO after source node table")
		}
		p.advance()
		to, err := p.parseSQLServerObjectName("node table")
		if err != nil {
			return err
		}
		conn.Pairs = append(conn.Pairs, ast.SQLServerEdgePair{From: from, To: to})
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after CONNECTION pairs")
	}
	if p.isType(models.TokenTypeOn) && p.peekTypeAt(1) == models.TokenTypeDelete {
		p.advance()
		p.advance()
		switch p.wordAt(0) {
		case "CASCADE":
			conn.OnDelete = "CASCADE"
			p.advance()
		case "NO":
			p.advance()
			if !p.isUnquotedWord("ACTION") {
				return p.expectedError("ACTION after ON DELETE NO")
			}
			p.advance()
			conn.OnDelete = "NO ACTION"
		default:
			return p.expectedError("CASCADE or NO ACTION after ON DELETE")
		}
	}
	return nil
}

func (p *Parser) parseSQLServerObjectName(expected string) (ast.ObjectName, error) {
	from, noted := p.currentPos, p.hasLostDelimiter
	name, quote, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return ast.ObjectName{}, p.qualifiedNameError(err, expected)
	}
	n := ast.ObjectName{Name: name, Quote: quote}
	if p.hasLostDelimiter != noted {
		n.SetNameDots(p.recoverNameDots(from))
	}
	return n, nil
}
