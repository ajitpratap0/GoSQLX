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

func (p *Parser) mysqlAdministrativeKind(verb, word string, i int) string {
	if verb == "CREATE" && word == "LOGFILE" && p.wordAt(i+1) == "GROUP" {
		return "CREATE LOGFILE GROUP"
	}
	return ""
}

// markMySQLAdministrativeAlter leaves event bodies to the routine checks.
// ALTER PROCEDURE and ALTER FUNCTION in MySQL only change characteristics.
func (p *Parser) markMySQLAdministrativeAlter(u *ast.UtilityStatement, start, end int) {
	switch u.Kind {
	case "ALTER PROCEDURE", "ALTER FUNCTION":
		u.Administrative = true
	case "ALTER EVENT":
		if !u.Unchecked && p.formFlags&skipStatementChecks == 0 {
			u.Administrative = true
			return
		}
		for i := start + 2; i < end; i++ {
			if p.tokens[i].Token.Type == models.TokenTypeLParen {
				if next := p.groupEnd(i); next > i {
					i = next - 1
					continue
				}
			}
			if p.utilityWord(i) == "DO" {
				return
			}
		}
		u.Administrative = true
	}
}

func (p *Parser) parseMySQLResignal() (ast.Statement, error) {
	if p.wordAt(1) == "SQLSTATE" {
		stmt, err := p.mysqlSignal()
		if err != nil {
			return nil, err
		}
		s := stmt.(*ast.SignalStatement)
		s.Resignal = true
		return s, nil
	}
	p.advance() // RESIGNAL
	s := &ast.SignalStatement{Resignal: true}
	if !p.isType(models.TokenTypeSet) && p.isIdentifier() {
		s.Condition = ast.ObjectName{Name: p.currentToken.Token.Value, Quote: p.currentNameQuote()}
		p.advance()
	}
	if p.matchType(models.TokenTypeSet) {
		var err error
		s.Items, err = p.mysqlDiagnosticItems(true, true)
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (p *Parser) formattedExplainConnectionAhead() bool {
	return p.isUnquotedWord("FORMAT") && p.peekTypeAt(1) == models.TokenTypeEq &&
		p.wordAt(3) == "FOR" && p.wordAt(4) == "CONNECTION"
}

func (p *Parser) parseFormattedExplainForConnection(keyword string) (ast.Statement, error) {
	p.advance() // FORMAT
	p.advance() // =
	format := p.wordAt(0)
	if format != "JSON" && !(p.IsMySQL() && format == "TRADITIONAL") {
		return nil, p.expectedError("EXPLAIN FOR CONNECTION format")
	}
	p.advance()
	p.advance() // FOR
	p.advance() // CONNECTION
	if !p.isType(models.TokenTypeNumber) || !isDecimalDigitString(p.currentToken.Token.Value) {
		return nil, p.expectedError("connection ID")
	}
	id, err := p.parsePrimaryExpression()
	if err != nil {
		return nil, err
	}
	return &ast.ExplainStatement{Keyword: keyword, ConnectionFormat: format, ConnectionID: id}, nil
}

const mysqlAlterEventSchedule = `ON SCHEDULE {AT <expr> | EVERY <expr> {YEAR | QUARTER | MONTH | WEEK | DAY | HOUR | MINUTE | SECOND
	| YEAR_MONTH | DAY_HOUR | DAY_MINUTE | DAY_SECOND | HOUR_MINUTE | HOUR_SECOND | MINUTE_SECOND} [STARTS <expr>] [ENDS <expr>]}`

const mysqlAlterEventDetails = `ON COMPLETION [NOT] PRESERVE | RENAME TO <name> | ENABLE | COMMENT <str> | ` + mysqlAlterEventSchedule

const mysqlEventDefiner = `DEFINER = {CURRENT_USER [( )] | <account>}`

var mysqlAdministrativeForms = []utilityForm{
	{"ALTER EVENT", dialectMySQL, `ALTER [` + mysqlEventDefiner + `] EVENT <name> {` + mysqlAlterEventDetails + ` | DISABLE [ON {SLAVE | REPLICA}]}...`},
	{"ALTER EVENT", dialectMariaDB, `ALTER [` + mysqlEventDefiner + `] EVENT <name> {` + mysqlAlterEventDetails + ` | DISABLE [ON SLAVE]}...`},
	{"ALTER EVENT", dialectMySQLFamily, `ALTER ` + mysqlEventDefiner + ` EVENT <name>`},
	{"ALTER PROCEDURE|ALTER FUNCTION", dialectMySQLFamily, `ALTER {PROCEDURE | FUNCTION} <name> {COMMENT <str> | LANGUAGE SQL
		| CONTAINS SQL | NO SQL | READS SQL DATA | MODIFIES SQL DATA | SQL SECURITY {DEFINER | INVOKER}}...`},
	{"CREATE LOGFILE GROUP", dialectMySQL, `CREATE LOGFILE GROUP <id> ADD UNDOFILE <str> [{INITIAL_SIZE | UNDO_BUFFER_SIZE} [=] <val>
		| NODEGROUP [=] <num> | WAIT | COMMENT [=] <str>]... ENGINE [=] {NDB | NDBCLUSTER}`},
}
