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

// redshiftStatement recognizes these forms before the generic utility parser
// can consume MASKING POLICY or GRANT as a verbatim statement.
func (p *Parser) redshiftStatement() (ast.Statement, error) {
	switch {
	case p.isUnquotedWord("USE"):
		pos := p.currentLocation()
		p.advance()
		if !p.isIdentifier() {
			return nil, p.expectedError("database name")
		}
		stmt := &ast.UseStatement{Name: p.currentToken.Token.Value, NameQuote: p.currentNameQuote(), Pos: pos}
		p.advance()
		return stmt, nil
	case p.isUnquotedWord("CANCEL"):
		p.advance()
		if !p.isType(models.TokenTypeNumber) || !isDecimalDigitString(p.currentToken.Token.Value) {
			return nil, p.expectedError("process ID")
		}
		s := &ast.CancelStatement{PID: p.currentToken.Token.Value}
		p.advance()
		if p.isStringLiteral() {
			msg, err := p.parsePrimaryExpression()
			if err != nil {
				return nil, err
			}
			s.Message = msg
		}
		return s, nil
	case p.isType(models.TokenTypeCreate), p.isUnquotedWord("ATTACH"), p.isUnquotedWord("DETACH"):
		if (p.peekValueIs(1, "MASKING") || p.peekValueIs(1, "RLS")) && p.peekValueIs(2, "POLICY") {
			return p.redshiftPolicy()
		}
		if p.isType(models.TokenTypeCreate) && p.wordAt(1) == "MODEL" {
			return p.parseRedshiftCreateModel()
		}
		if p.isType(models.TokenTypeCreate) && p.peekValueIs(1, "GROUP") {
			p.advance()
			p.advance()
			group, ok := p.decodeObjectName()
			if !ok {
				return nil, p.expectedError("group name")
			}
			s := &ast.CreateGroupStatement{Name: group, With: p.acceptWords("WITH")}
			if p.acceptWords("USER") {
				if s.Users, ok = p.decodeObjectNames(); !ok {
					return nil, p.expectedError("user name")
				}
			} else if s.With {
				return nil, p.expectedError("USER after WITH")
			}
			return s, nil
		}
		if !p.isType(models.TokenTypeCreate) {
			return nil, nil
		}
		fallthrough
	case p.isType(models.TokenTypeAlter), p.isType(models.TokenTypeDrop):
		if p.peekValueIs(1, "DATASHARE") {
			return p.redshiftDatashare()
		}
	case p.isUnquotedWord("GRANT"), p.isUnquotedWord("REVOKE"):
		if p.peekValueIs(1, "USAGE") && p.peekValueIs(2, "ON") && p.peekValueIs(3, "DATASHARE") {
			return p.redshiftDatashare()
		}
		return p.maybeRedshiftIAMGrant()
	}
	return nil, nil
}

func (p *Parser) redshiftPolicy() (ast.Statement, error) {
	s := &ast.RedshiftPolicyStatement{Detach: p.isUnquotedWord("DETACH"), Attach: p.isUnquotedWord("ATTACH"), Kind: p.wordAt(1)}
	p.advance()
	p.advance()
	p.advance()
	var ok bool
	if !s.Attach && !s.Detach && s.Kind == "MASKING" {
		s.IfNotExists = p.acceptWords("IF", "NOT", "EXISTS")
	}
	if s.Name, ok = p.decodeObjectName(); !ok {
		return nil, p.expectedError("policy name")
	}
	if !s.Attach && !s.Detach {
		if p.acceptWords("WITH") {
			params, err := p.parseTypedParameters()
			if err != nil {
				return nil, err
			}
			if len(params) == 0 {
				return nil, p.expectedError("policy input parameters")
			}
			s.Parameters = params
		} else if s.Kind == "MASKING" {
			return nil, p.expectedError("WITH")
		}
		if s.Kind == "RLS" && p.acceptWords("AS") {
			if s.Alias, ok = p.decodeObjectName(); !ok {
				return nil, p.expectedError("policy alias")
			}
		}
		if !p.acceptWords("USING") || !p.isType(models.TokenTypeLParen) {
			return nil, p.expectedError("USING (expression)")
		}
		p.advance()
		expr, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(") after policy expression")
		}
		p.advance()
		s.Using = expr
		return s, nil
	}
	if !p.acceptWords("ON") {
		return nil, p.expectedError("ON")
	}
	s.TableKeyword = s.Kind == "RLS" && p.acceptWords("TABLE")
	if s.Table, ok = p.decodeObjectName(); !ok {
		return nil, p.expectedError("table name")
	}
	if s.Kind == "RLS" && p.isType(models.TokenTypeComma) {
		p.advance()
		if s.MoreTables, ok = p.decodeObjectNames(); !ok {
			return nil, p.expectedError("table name")
		}
	}
	if s.Kind == "MASKING" {
		if s.Columns, ok = p.decodeParenNames(); !ok {
			return nil, p.expectedError("masked column list")
		}
		if !s.Detach && p.acceptWords("USING") {
			if s.Inputs, ok = p.decodeParenNames(); !ok {
				return nil, p.expectedError("input columns")
			}
		}
	}
	preposition := "TO"
	if s.Detach {
		preposition = "FROM"
	}
	if !p.acceptWords(preposition) {
		return nil, p.expectedError(preposition)
	}
	for i := 0; ; i++ {
		var principal ast.RedshiftPrincipal
		if p.acceptWords("PUBLIC") {
			principal.Kind = "PUBLIC"
		} else {
			if p.acceptWords("ROLE") {
				principal.Kind = "ROLE"
			}
			if principal.Name, ok = p.decodeObjectName(); !ok {
				return nil, p.expectedError("user or role")
			}
		}
		if i == 0 {
			s.PrincipalKind, s.Principal = principal.Kind, principal.Name
		} else {
			s.MorePrincipals = append(s.MorePrincipals, principal)
		}
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance()
	}
	if !s.Detach && s.Kind == "MASKING" && p.acceptWords("PRIORITY") {
		if !p.isType(models.TokenTypeNumber) || !isDecimalDigitString(p.currentToken.Token.Value) {
			return nil, p.expectedError("priority number")
		}
		s.Priority = p.currentToken.Token.Value
		p.advance()
	}
	return s, nil
}

func (p *Parser) redshiftDatashare() (ast.Statement, error) {
	s := &ast.DatashareStatement{Verb: p.wordAt(0)}
	p.advance()
	grant := s.Verb == "GRANT" || s.Verb == "REVOKE"
	if grant {
		p.advance() // USAGE
		p.advance() // ON
	}
	p.advance() // DATASHARE
	if s.Verb == "DROP" {
		s.IfExists = p.acceptWords("IF", "EXISTS")
	}
	var ok bool
	if s.Name, ok = p.decodeObjectName(); !ok {
		return nil, p.expectedError("datashare name")
	}
	switch {
	case grant:
		if s.Verb == "GRANT" && !p.acceptWords("TO") || s.Verb == "REVOKE" && !p.acceptWords("FROM") {
			return nil, p.expectedError("recipient clause")
		}
		s.RecipientKind = p.wordAt(0)
		if s.RecipientKind != "NAMESPACE" && s.RecipientKind != "ACCOUNT" {
			return nil, p.expectedError("NAMESPACE or ACCOUNT")
		}
		p.advance()
		if !p.isStringLiteral() {
			return nil, p.expectedError("recipient string")
		}
		value, err := p.parsePrimaryExpression()
		if err != nil {
			return nil, err
		}
		s.Recipient = value
		if s.Verb == "GRANT" && s.RecipientKind == "ACCOUNT" {
			s.ViaDataCatalog = p.acceptWords("VIA", "DATA", "CATALOG")
		}
	case s.Verb == "DROP":
	case s.Verb == "DESC":
		return p.parseDatashareOrigin(s)
	case p.isUnquotedWord("SET") || s.Verb == "CREATE" && p.isUnquotedWord("PUBLICACCESSIBLE"):
		s.Set = p.acceptWords("SET")
		include := s.Verb == "ALTER" && p.acceptWords("INCLUDENEW")
		if !include && !p.acceptWords("PUBLICACCESSIBLE") {
			return nil, p.expectedError("datashare setting")
		}
		if p.tokenIsEq(p.currentPos) {
			s.Equals = true
			p.advance()
		}
		flag := p.isUnquotedWord("TRUE")
		if !flag && !p.isUnquotedWord("FALSE") {
			return nil, p.expectedError("TRUE or FALSE")
		}
		p.advance()
		if include {
			s.IncludeNew = &flag
			if !p.acceptWords("FOR", "SCHEMA") {
				return nil, p.expectedError("FOR SCHEMA")
			}
			if s.Schema, ok = p.decodeObjectName(); !ok {
				return nil, p.expectedError("schema name")
			}
		} else {
			s.PublicAccessible = &flag
		}
	case s.Verb == "ALTER":
		s.Action = p.wordAt(0)
		if s.Action != "ADD" && s.Action != "REMOVE" {
			return nil, p.expectedError("ADD, REMOVE or SET")
		}
		p.advance()
		if p.acceptWords("ALL", "TABLES", "IN", "SCHEMA") {
			s.ObjectKind = "ALL TABLES IN SCHEMA"
		} else if p.acceptWords("ALL", "FUNCTIONS", "IN", "SCHEMA") {
			s.ObjectKind = "ALL FUNCTIONS IN SCHEMA"
		} else if p.acceptWords("FUNCTION") {
			s.ObjectKind = "FUNCTION"
			return p.redshiftShareFunctions(s)
		} else {
			s.ObjectKind = p.wordAt(0)
			if s.ObjectKind != "SCHEMA" && s.ObjectKind != "TABLE" {
				return nil, p.expectedError("TABLE or SCHEMA")
			}
			p.advance()
		}
		if s.Objects, ok = p.decodeObjectNames(); !ok {
			return nil, p.expectedError("datashare object name")
		}
	}
	if s.Verb == "CREATE" {
		s.ManagedByADX = p.acceptWords("MANAGEDBY", "ADX")
	}
	return s, nil
}

func (p *Parser) redshiftShareFunctions(s *ast.DatashareStatement) (ast.Statement, error) {
	for {
		n, ok := p.decodeObjectName()
		if !ok || !p.isType(models.TokenTypeLParen) {
			return nil, p.expectedError("function name and signature")
		}
		p.advance()
		fn := ast.DatashareFunction{Name: n}
		if !p.isType(models.TokenTypeRParen) {
			for {
				typ, err := p.parseDataType()
				if err != nil {
					return nil, err
				}
				fn.Types = append(fn.Types, typ)
				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance()
			}
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(") after signature")
		}
		p.advance()
		s.Functions = append(s.Functions, fn)
		if !p.isType(models.TokenTypeComma) {
			return s, nil
		}
		p.advance()
	}
}

// isSuperPath permits field selection after subscripting a SUPER value.
func isSuperPath(e ast.Expression) bool {
	switch e.(type) {
	case *ast.ArraySubscriptExpression, *ast.FieldAccessExpression:
		return true
	}
	return false
}

// redshiftActionStart keeps the Redshift forms out of permissive ALTER
// fallbacks without capturing other vendors' partition definitions.
func (p *Parser) redshiftActionStart(word string) bool {
	if word == "ROW" {
		return p.peekValueIs(1, "LEVEL") && p.peekValueIs(2, "SECURITY")
	}
	if word != "ADD" {
		return false
	}
	i := 1
	if p.peekValueIs(1, "IF") && p.peekValueIs(2, "NOT") && p.peekValueIs(3, "EXISTS") {
		i = 4
	}
	return p.peekValueIs(i, "PARTITION") && (p.IsRedshift() || p.peekTypeAt(i+1) == models.TokenTypeLParen && p.peekTypeAt(i+3) == models.TokenTypeEq)
}

func (p *Parser) redshiftTableAction(op *ast.AlterTableOperation, word string) (*ast.AlterTableOperation, error) {
	p.advance()
	if word == "ROW" {
		if !p.isUnquotedWord("LEVEL") || !p.peekValueIs(1, "SECURITY") {
			return nil, p.expectedError("ROW LEVEL SECURITY")
		}
		p.advance()
		p.advance()
		if !p.isUnquotedWord("ON") && !p.isUnquotedWord("OFF") {
			return nil, p.expectedError("ON or OFF")
		}
		op.Type = ast.AlterTableOther
		op.Keyword = "ROW LEVEL SECURITY " + p.wordAt(0)
		p.advance()
		if p.acceptWords("CONJUNCTION", "TYPE") {
			if !p.isUnquotedWord("AND") && !p.isUnquotedWord("OR") {
				return nil, p.expectedError("AND or OR")
			}
			op.Conjunction = p.wordAt(0)
			p.advance()
		}
		op.ForDatashares = p.acceptWords("FOR", "DATASHARES")
		return op, nil
	}
	if p.isUnquotedWord("IF") {
		if !p.peekValueIs(1, "NOT") || !p.peekValueIs(2, "EXISTS") {
			return nil, p.expectedError("IF NOT EXISTS")
		}
		op.IfNotExists = true
		p.advance()
		p.advance()
		p.advance()
	}
	op.Type = ast.AddExternalPartition
	for {
		p.advance() // PARTITION
		values, err := p.parseWarehouseAssignments(false)
		if err != nil {
			return nil, err
		}
		if !p.acceptWords("LOCATION") || !p.isStringLiteral() {
			return nil, p.expectedError("LOCATION and partition location string")
		}
		location := p.parseStringLiteral()
		if op.PartitionValues == nil {
			op.PartitionValues, op.Location = values, location
		} else {
			op.MorePartitions = append(op.MorePartitions, ast.ExternalPartition{Values: values, Location: location})
		}
		if !p.isUnquotedWord("PARTITION") {
			break
		}
	}
	return op, nil
}

func (p *Parser) redshiftEncoding(op *ast.AlterTableOperation) (bool, error) {
	if !p.IsRedshift() {
		return false, p.expectedError("Redshift for ENCODE")
	}
	p.advance()
	if p.wordAt(0) == "" {
		return false, p.expectedError("compression encoding")
	}
	sub := ast.AlterColumnOther
	op.AlterColumnOp = &sub
	op.Keyword = "ENCODE"
	op.Encoding = p.currentToken.Token.Value
	p.advance()
	return true, nil
}

func (p *Parser) redshiftAtAlias(ref *ast.TableReference, as bool) error {
	if as && p.isType(models.TokenTypeComma) {
		p.keepRedshiftUnpivotInputAlias(ref)
	}
	if !p.isUnquotedWord("AT") {
		return nil
	}
	p.advance()
	id, ok := p.decodeIdentifier()
	if !ok {
		return p.expectedError("index or key alias after AT")
	}
	ref.EnsureModifiers().WithOffset = &ast.WithOffsetClause{At: true, Alias: id.Name, AliasQuote: id.Quotes}
	ref.AliasAS = as
	return nil
}

// isWarehouseTable reports whether a FROM item is Redshift's object UNPIVOT
// (UNPIVOT t.obj AS v AT k) or, in a Snowflake flow step, an earlier result.
func (p *Parser) isWarehouseTable() bool {
	if p.scope == scopeFlowStep {
		return p.isFlowReference()
	}
	return p.isUnquotedWord("UNPIVOT") && (p.peekTypeAt(2) == models.TokenTypePeriod || p.peekTypeAt(2) == models.TokenTypeLBracket)
}

// parseWarehouseTable parses the FROM item isWarehouseTable found into ref.
func (p *Parser) parseWarehouseTable(ref *ast.TableReference) error {
	if p.scope == scopeFlowStep {
		ref.EnsureModifiers().FlowResult = true
		ref.Name = p.currentToken.Token.Value
		p.advance()
		return nil
	}
	p.advance() // UNPIVOT
	return p.parseRedshiftUnpivotObject(ref)
}
