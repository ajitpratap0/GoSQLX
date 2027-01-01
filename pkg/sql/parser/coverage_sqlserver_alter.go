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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) parseSQLServerAlterHead(op *ast.AlterTableOperation, word *string) (bool, error) {
	action := *word
	if action == "WITH" {
		mode := p.wordAt(1)
		if mode != "CHECK" && mode != "NOCHECK" {
			return false, nil
		}
		action = p.wordAt(2)
		if action != "ADD" && action != "CHECK" && action != "NOCHECK" {
			return false, nil
		}
		if p.dialectTyped != dialect.SQLServer {
			if action == "CHECK" || action == "NOCHECK" {
				return false, p.expectedError("SQL Server constraint checking action")
			}
			return false, nil
		}
		op.Modifier = "WITH " + mode
		p.advance()
		p.advance()
		*word = action
		if action == "ADD" {
			return false, nil // the caller parses ADD [CONSTRAINT]
		}
	} else if p.peekTypeAt(3) != models.TokenTypeComma {
		return false, nil // single unprefixed action already uses the legacy path
	}
	return true, p.parseSQLServerConstraintChecking(op, action == "CHECK")
}

func (p *Parser) parseSQLServerConstraintChecking(op *ast.AlterTableOperation, check bool) error {
	p.advance() // CHECK / NOCHECK
	if !p.matchType(models.TokenTypeConstraint) {
		return p.expectedError("CONSTRAINT after CHECK or NOCHECK")
	}
	op.Type = ast.SetConstraintChecking
	x := &ast.SQLServerAlterTableOptions{Check: check, AllConstraints: p.matchType(models.TokenTypeAll)}
	op.SQLServer = x
	if x.AllConstraints {
		return nil
	}
	for {
		if !p.isOptionNameToken(0) {
			return p.expectedError("constraint name or ALL")
		}
		op.ExtraNames = append(op.ExtraNames, &ast.Ident{Name: p.currentToken.Token.Value, Quote: p.aliasNameQuote()})
		p.advance()
		if !p.isType(models.TokenTypeComma) || p.alterActionStartsAt(p.currentPos+1) {
			return nil
		}
		p.advance()
	}
}

func (p *Parser) parseSQLServerAlterColumnOptions(op *ast.AlterTableOperation) error {
	if op.NoColumnKeyword {
		return p.expectedError("ALTER COLUMN before WITH (ONLINE)")
	}
	p.advance() // WITH
	opts, err := p.parseSQLServerOptionList(false)
	if err != nil {
		return err
	}
	if len(opts) != 1 || opts[0].Name != "ONLINE" || !sqlServerOnOff(&opts[0]) || len(opts[0].WaitAtLowPriority) > 0 {
		return p.expectedError("WITH (ONLINE = ON or OFF) after ALTER COLUMN")
	}
	op.SQLServer = &ast.SQLServerAlterTableOptions{With: opts}
	return nil
}

func (p *Parser) parseSQLServerAlterColumnProperty(op *ast.AlterTableOperation, action, property string) error {
	if p.dialectTyped != dialect.SQLServer && !p.anyEngine() || op.NoColumnKeyword {
		return p.expectedError("SQL Server ALTER COLUMN " + action + " " + property)
	}
	p.advance() // ADD / DROP
	x := &ast.SQLServerAlterTableOptions{Add: action == "ADD", Property: property}
	op.SQLServer = x
	sub := ast.AlterColumnSQLServerProperty
	op.AlterColumnOp = &sub
	if x.Add && property == "MASKED" {
		var err error
		x.Mask, err = p.parseSQLServerMask()
		return err
	}
	p.advance() // property
	if p.isType(models.TokenTypeWith) && p.peekTypeAt(1) == models.TokenTypeLParen {
		p.advance() // WITH
		var err error
		x.With, err = p.parseSQLServerOptionList(false)
		return err
	}
	return nil
}

func (p *Parser) parseAlterAddColumnDef(op *ast.AlterTableOperation) (*ast.ColumnDef, error) {
	def, err := p.parseCoverageAddColumn(op.Type)
	if err != nil || op.Type != ast.AddColumn || !p.isType(models.TokenTypeWith) || !p.peekValueIs(1, "VALUES") ||
		p.dialectTyped != dialect.SQLServer {
		return def, err
	}
	if len(def.Constraints) == 0 || def.Constraints[len(def.Constraints)-1].Type != "DEFAULT" {
		return nil, p.expectedError("DEFAULT before WITH VALUES")
	}
	p.advance() // WITH
	p.advance() // VALUES
	def.Constraints[len(def.Constraints)-1].Tail = &ast.ConstraintTail{SQLServer: &ast.SQLServerConstraintOptions{WithValues: true}}
	return def, nil
}

func (p *Parser) parseSQLServerDefaultForValues(c *ast.TableConstraint) {
	p.advance() // WITH
	p.advance() // VALUES
	c.Tail = &ast.ConstraintTail{SQLServer: &ast.SQLServerConstraintOptions{WithValues: true}}
}

func sqlServerOnOff(opt *ast.SQLServerOption) bool {
	return opt.ValueKind == ast.TableOptionWord && (equalsUpper(opt.Value, "ON") || equalsUpper(opt.Value, "OFF"))
}
