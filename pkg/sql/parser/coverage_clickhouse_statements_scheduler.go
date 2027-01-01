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

func (p *Parser) isClickHouseSchedulerCreate() bool {
	offset := 0
	if p.isType(models.TokenTypeOr) && p.peekTypeAt(1) == models.TokenTypeReplace {
		offset = 2
	}
	name := p.utilityWord(p.currentPos + offset)
	return name == "WORKLOAD" || name == "RESOURCE"
}

func (p *Parser) parseClickHouseSchedulerCreate() (ast.Statement, error) {
	head := ast.ClickHouseSchedulerObject{}
	if p.matchType(models.TokenTypeOr) {
		p.advance() // REPLACE
		head.OrReplace = true
	}
	kind := p.utilityWord(p.currentPos)
	p.advance() // WORKLOAD or RESOURCE
	if !head.OrReplace && p.isType(models.TokenTypeIf) && p.utilityWord(p.currentPos+1) == "NOT" && p.utilityWord(p.currentPos+2) == "EXISTS" {
		p.advance()
		p.advance()
		p.advance()
		head.IfNotExists = true
	}
	var err error
	head.Name, err = p.parseClickHouseSimpleName()
	if err != nil {
		return nil, err
	}
	if p.isType(models.TokenTypeOn) && p.utilityWord(p.currentPos+1) == "CLUSTER" {
		p.advance()
		p.advance()
		head.Cluster, err = p.parseClickHouseNamedValue()
		if err != nil {
			return nil, err
		}
	}
	if kind == "WORKLOAD" {
		return p.parseClickHouseWorkload(head)
	}
	return p.parseClickHouseResource(head)
}

func (p *Parser) parseClickHouseSimpleName() (*ast.Identifier, error) {
	if !p.isQuerySettingName() {
		return nil, p.expectedError("identifier")
	}
	name := p.currentColumnIdent()
	p.advance()
	return name, nil
}

func (p *Parser) parseClickHouseNamedValue() (ast.Expression, error) {
	if p.isStringLiteral() {
		return p.parseStringLiteralExpr(), nil
	}
	name, err := p.parseClickHouseSimpleName()
	if err != nil {
		return nil, err
	}
	return name, nil
}

func (p *Parser) parseClickHouseWorkload(head ast.ClickHouseSchedulerObject) (ast.Statement, error) {
	stmt := &ast.CreateWorkloadStatement{ClickHouseSchedulerObject: head}
	if p.matchType(models.TokenTypeIn) {
		var err error
		stmt.Parent, err = p.parseClickHouseSimpleName()
		if err != nil {
			return nil, err
		}
	}
	if !p.hasStatementSettings() {
		return stmt, nil
	}
	p.advance() // SETTINGS
	for {
		name, err := p.parseClickHouseObjectName()
		if err != nil {
			return nil, err
		}
		if !p.matchType(models.TokenTypeEq) {
			return nil, p.expectedError("=")
		}
		value, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		setting := ast.WorkloadSetting{Name: name, Value: value}
		if p.matchType(models.TokenTypeFor) {
			setting.Resource, err = p.parseClickHouseSimpleName()
			if err != nil {
				return nil, err
			}
		}
		stmt.Settings = append(stmt.Settings, setting)
		if !p.matchType(models.TokenTypeComma) {
			return stmt, nil
		}
	}
}

func (p *Parser) parseClickHouseResource(head ast.ClickHouseSchedulerObject) (ast.Statement, error) {
	stmt := &ast.CreateResourceStatement{ClickHouseSchedulerObject: head}
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( before resource operations")
	}
	var threadResource bool
	for {
		var op ast.ClickHouseResourceOperation
		switch word := p.utilityWord(p.currentPos); word {
		case "MASTER", "WORKER":
			if len(stmt.Operations) != 0 && !threadResource {
				return nil, p.expectedError("READ or WRITE disk operation")
			}
			threadResource = true
			p.advance()
			if !p.isUnquotedWord("THREAD") {
				return nil, p.expectedError("THREAD")
			}
			p.advance()
			op.Kind = word + " THREAD"
		case "READ", "WRITE":
			if threadResource {
				return nil, p.expectedError("MASTER or WORKER thread operation")
			}
			p.advance()
			if op.AnyDisk = p.isUnquotedWord("ANY"); op.AnyDisk {
				p.advance()
			}
			if !p.isUnquotedWord("DISK") {
				return nil, p.expectedError("DISK")
			}
			p.advance()
			op.Kind = word
			if !op.AnyDisk {
				var err error
				op.Disk, err = p.parseClickHouseSimpleName()
				if err != nil {
					return nil, err
				}
			}
		default:
			return nil, p.expectedError("resource operation")
		}
		stmt.Operations = append(stmt.Operations, op)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after resource operations")
	}
	return stmt, nil
}

func (p *Parser) parseClickHouseExecuteAs() (ast.Statement, error) {
	pos := p.currentLocation()
	p.advance() // EXECUTE
	p.advance() // AS
	user, err := p.parseClickHouseNamedValue()
	if err != nil {
		return nil, err
	}
	stmt := &ast.ClickHouseExecuteAsStatement{User: user, Pos: pos}
	if p.isType(models.TokenTypeEOF) || p.isType(models.TokenTypeSemicolon) {
		return stmt, nil
	}
	if p.isUnquotedWord("EXECUTE") {
		return nil, p.expectedError("a statement after EXECUTE AS")
	}
	err = p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	// The body is a complete statement, including utility statements whose
	// parser checks the statement boundary.
	savedBoundary := p.implicitEnd
	p.markImplicitEnd(p.currentPos)
	stmt.Body, err = p.parseStatement()
	p.implicitEnd = savedBoundary
	if err != nil {
		return nil, err
	}
	return stmt, nil
}

// CREATE RESOURCE can also start unrelated vendor utility statements. The
// disk and thread list is specific to ClickHouse's scheduler.
func (p *Parser) isClickHouseResourceOperations() bool {
	for i := p.currentPos + 1; i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			switch p.utilityWord(i + 1) {
			case "READ", "WRITE":
				return p.utilityWord(i+2) == "DISK" || p.utilityWord(i+2) == "ANY" && p.utilityWord(i+3) == "DISK"
			case "MASTER", "WORKER":
				return p.utilityWord(i+2) == "THREAD"
			}
			return false
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return false
		}
	}
	return false
}

func (p *Parser) parseUtilityExecuteAs() (ast.Statement, bool, error) {
	if p.dialectTyped == dialect.ClickHouse {
		stmt, err := p.parseClickHouseExecuteAs()
		return stmt, true, err
	}
	if p.dialectTyped == dialect.SQLServer || p.anyEngine() {
		if principal := p.utilityWord(p.currentPos + 2); (principal == "USER" || principal == "LOGIN") && p.peekTypeAt(3) == models.TokenTypeEq {
			return p.parseVerbatimArgs("EXECUTE")
		}
		if p.peekValueIs(2, "CALLER") && (p.peekTypeAt(3) == models.TokenTypeEOF || p.peekTypeAt(3) == models.TokenTypeSemicolon) {
			return p.parseVerbatimArgs("EXECUTE")
		}
	}
	return nil, true, p.expectedError("EXECUTE arguments")
}
