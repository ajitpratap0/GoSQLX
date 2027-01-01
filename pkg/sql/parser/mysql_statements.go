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
)

func (p *Parser) mysqlWords(words ...string) error {
	for _, w := range words {
		if !p.isWord(w) {
			return p.expectedError(w)
		}
		p.advance()
	}
	return nil
}

func (p *Parser) mysqlDiagnosticsAhead() bool {
	return p.peekValueIs(1, "DIAGNOSTICS") || p.peekValueIs(1, "CURRENT") && p.peekValueIs(2, "DIAGNOSTICS")
}

func (p *Parser) mysqlStandalone() (ast.Statement, error) {
	switch {
	case p.isWord("SIGNAL"):
		return p.mysqlSignal()
	case p.isUnquotedWord("RESIGNAL"):
		return p.parseMySQLResignal()
	case p.isWord("GET") && p.mysqlDiagnosticsAhead():
		return p.mysqlDiagnostics()
	case p.IsMySQL() && p.isWord("IMPORT"):
		if err := p.mysqlWords("IMPORT", "TABLE", "FROM"); err != nil {
			return nil, err
		}
		s := &ast.ImportTableStatement{}
		for {
			if !p.isStringLiteral() {
				return nil, p.expectedError("SDI file name")
			}
			s.Files = append(s.Files, p.parseStringLiteralExpr())
			if !p.isType(models.TokenTypeComma) {
				return s, nil
			}
			p.advance()
		}
	case p.IsMySQL() && p.isWord("CLONE"):
		if err := p.mysqlWords("CLONE", "LOCAL", "DATA", "DIRECTORY"); err != nil {
			return nil, err
		}
		if p.isType(models.TokenTypeEq) {
			p.advance()
		}
		if !p.isStringLiteral() {
			return nil, p.expectedError("clone directory")
		}
		return &ast.CloneStatement{LocalDirectory: p.parseStringLiteralExpr()}, nil
	}
	return nil, nil
}

func (p *Parser) mysqlAlterInstance() (ast.Statement, error) {
	if err := p.mysqlWords("INSTANCE"); err != nil {
		return nil, err
	}
	if p.isWord("RELOAD") {
		if err := p.mysqlWords("RELOAD", "TLS"); err != nil {
			return nil, err
		}
		return &ast.AlterInstanceStatement{Action: "RELOAD TLS"}, nil
	}
	if err := p.mysqlWords("ROTATE"); err != nil {
		return nil, err
	}
	if !p.isWord("INNODB") && !p.isWord("BINLOG") {
		return nil, p.expectedError("INNODB or BINLOG")
	}
	s := &ast.AlterInstanceStatement{Action: "ROTATE", KeyType: p.wordAt(0)}
	p.advance()
	if err := p.mysqlWords("MASTER", "KEY"); err != nil {
		return nil, err
	}
	return s, nil
}

func (p *Parser) mysqlSignal() (ast.Statement, error) {
	p.advance()
	if err := p.mysqlWords("SQLSTATE"); err != nil {
		return nil, err
	}
	s := &ast.SignalStatement{}
	if p.isWord("VALUE") {
		p.advance()
		s.ValueKeyword = true
	}
	state := p.currentToken.Token.Value
	if !p.isStringLiteral() || len(state) != 5 || strings.HasPrefix(state, "00") {
		return nil, p.expectedError("five-character error SQLSTATE")
	}
	for _, c := range state {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z') {
			return nil, p.expectedError("SQLSTATE")
		}
	}
	s.SQLState = state
	p.advance()
	if p.isType(models.TokenTypeSet) {
		p.advance()
		var err error
		s.Items, err = p.mysqlDiagnosticItems(true, true)
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (p *Parser) mysqlDiagnostics() (ast.Statement, error) {
	p.advance()
	s := &ast.GetDiagnosticsStatement{}
	if p.isWord("CURRENT") {
		s.Current = true
		p.advance()
	}
	if err := p.mysqlWords("DIAGNOSTICS"); err != nil {
		return nil, err
	}
	if p.isWord("CONDITION") {
		p.advance()
		if !p.isAnyType(models.TokenTypeNumber, models.TokenTypePlaceholder) {
			return nil, p.expectedError("condition number")
		}
		var err error
		s.Condition, err = p.parsePrimaryExpression()
		if err != nil {
			return nil, err
		}
	}
	var err error
	s.Items, err = p.mysqlDiagnosticItems(false, s.Condition != nil)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// SIGNAL assigns a value to a condition item. GET DIAGNOSTICS assigns a
// statement or condition item to a variable, with the operands reversed.
func (p *Parser) mysqlDiagnosticItems(signal, condition bool) ([]ast.DiagnosticItem, error) {
	var items []ast.DiagnosticItem
	for {
		var item ast.DiagnosticItem
		if !signal {
			if !p.isType(models.TokenTypePlaceholder) {
				return nil, p.expectedError("user variable")
			}
			var err error
			item.Value, err = p.parsePrimaryExpression()
			if err != nil {
				return nil, err
			}
			if !isUserVariable(item.Value) {
				return nil, p.expectedError("user variable")
			}
			if !p.isType(models.TokenTypeEq) {
				return nil, p.expectedError("=")
			}
			p.advance()
		}
		item.Name = p.wordAt(0)
		if !ast.ValidDiagnosticItem(item.Name, signal, condition) {
			return nil, p.expectedError("diagnostic item")
		}
		p.advance()
		if signal {
			for _, old := range items {
				if old.Name == item.Name {
					return nil, p.duplicateClauseError(item.Name)
				}
			}
			if !p.isType(models.TokenTypeEq) {
				return nil, p.expectedError("=")
			}
			p.advance()
			if !p.isStringLiteral() && !p.isAnyType(models.TokenTypeNumber, models.TokenTypePlaceholder) {
				return nil, p.expectedError("diagnostic value")
			}
			var err error
			item.Value, err = p.parsePrimaryExpression()
			if err != nil {
				return nil, err
			}
		}
		items = append(items, item)
		if !p.isType(models.TokenTypeComma) {
			return items, nil
		}
		p.advance()
	}
}

// The ODBC escape encloses a join group. The opening brace has not yet
// been consumed. Parse its operands using the normal table and join grammar.
func (p *Parser) mysqlOJ() (ast.TableReference, []ast.JoinClause, error) {
	p.advance()
	p.advance()
	first, err := p.parseFromTableReference()
	if err != nil {
		return ast.TableReference{}, nil, err
	}
	outer := p.peekValueIs(1, "OUTER")
	joins, err := p.parseJoinClauses(first, nil)
	if err != nil {
		return ast.TableReference{}, nil, err
	}
	if len(joins) == 0 || !p.isType(models.TokenTypeRBrace) {
		return ast.TableReference{}, nil, p.expectedError("joined table and }")
	}
	p.advance()
	if outer && (joins[0].Type == "LEFT" || joins[0].Type == "RIGHT" || joins[0].Type == "FULL") {
		joins[0].Type += " OUTER"
	}
	p.formFlags |= sourceForms
	g := &ast.JoinGroup{ODBC: true, Tables: []ast.TableReference{first}, Joins: joins}
	return ast.TableReference{Modifiers: &ast.TableModifiers{Group: g}}, nil, nil
}
