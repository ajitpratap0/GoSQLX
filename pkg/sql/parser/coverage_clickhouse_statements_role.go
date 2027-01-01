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

func (p *Parser) consumeClickHouseRole() bool {
	if p.dialectTyped == dialect.ClickHouse && p.isUnquotedWord("ROLE") {
		p.advance()
		return true
	}
	return false
}

func (p *Parser) parseClickHouseAlterRole(stmt *ast.AlterStatement) (*ast.AlterStatement, error) {
	if p.isType(models.TokenTypeIf) && p.utilityWord(p.currentPos+1) == "EXISTS" {
		p.advance()
		p.advance()
		stmt.IfExists = true
	}
	p.marks |= markSourceForms
	role := &ast.ClickHouseAlterRoleOptions{}
	for {
		name, err := p.parseClickHouseNamedValue()
		if err != nil {
			return nil, err
		}
		role.Names = append(role.Names, name)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	op := &ast.AlterRoleOperation{Type: ast.AlterClickHouseRole, ClickHouse: role}
	stmt.Operation = op
	settingsSeen := false
	for {
		var err error
		switch {
		case role.Cluster == nil && p.isType(models.TokenTypeOn) && p.utilityWord(p.currentPos+1) == "CLUSTER":
			p.advance()
			p.advance()
			role.Cluster, err = p.parseClickHouseNamedValue()
		case role.Storage == nil && p.matchType(models.TokenTypeIn):
			role.Storage, err = p.parseClickHouseSimpleName()
		case role.RenameTo == nil && p.matchType(models.TokenTypeRename):
			if !p.matchType(models.TokenTypeTo) || len(role.Names) != 1 {
				return nil, p.expectedError("TO after RENAME of a single role")
			}
			role.RenameTo, err = p.parseClickHouseNamedValue()
		case p.clickHouseRoleChangeStart():
			if p.isUnquotedWord("SETTINGS") {
				if settingsSeen {
					return nil, p.expectedError("a single SETTINGS clause")
				}
				settingsSeen = true
			}
			var change ast.ClickHouseRoleChange
			change, err = p.parseClickHouseRoleChange()
			if err == nil {
				role.Changes = append(role.Changes, change)
			}
		default:
			return stmt, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func (p *Parser) clickHouseRoleChangeStart() bool {
	switch p.utilityWord(p.currentPos) {
	case "SETTINGS", "ADD", "MODIFY", "DROP":
		return true
	}
	return false
}

func (p *Parser) parseClickHouseRoleChange() (ast.ClickHouseRoleChange, error) {
	change := ast.ClickHouseRoleChange{}
	if word := p.utilityWord(p.currentPos); word == "ADD" || word == "MODIFY" || word == "DROP" {
		change.Action = word
		p.advance()
		if change.All = word == "DROP" && p.matchType(models.TokenTypeAll); change.All {
			change.Kind = p.utilityWord(p.currentPos)
			if change.Kind != "SETTINGS" && change.Kind != "PROFILES" {
				return change, p.expectedError("SETTINGS or PROFILES")
			}
			p.advance()
			return change, nil
		}
	}
	change.Kind = p.utilityWord(p.currentPos)
	switch change.Kind {
	case "SETTING", "SETTINGS":
	case "PROFILE", "PROFILES":
		if change.Action != "ADD" && change.Action != "DROP" {
			return change, p.expectedError("ADD or DROP PROFILE")
		}
	default:
		return change, p.expectedError("SETTING or PROFILE")
	}
	p.advance()
	if change.Action == "" && p.isUnquotedWord("NONE") && p.peekTypeAt(1) != models.TokenTypeEq {
		change.None = true
		p.advance()
		return change, nil
	}
	for {
		setting, err := p.parseClickHouseRoleSetting(change.Action, change.Kind)
		if err != nil {
			return change, err
		}
		change.Entries = append(change.Entries, setting)
		if !p.matchType(models.TokenTypeComma) {
			return change, nil
		}
	}
}

func (p *Parser) parseClickHouseRoleSetting(action, kind string) (ast.ClickHouseRoleSetting, error) {
	var setting ast.ClickHouseRoleSetting
	if kind == "PROFILE" || kind == "PROFILES" || action == "" && p.isUnquotedWord("PROFILE") && p.peekTypeAt(1) != models.TokenTypeEq {
		if action == "" {
			setting.ProfileKeyword = true
			p.advance()
		}
		profile, err := p.parseClickHouseNamedValue()
		setting.Profile = profile
		return setting, err
	}
	name, err := p.parseClickHouseObjectName()
	if err != nil {
		return setting, err
	}
	setting.Name = name
	if action == "DROP" {
		return setting, nil
	}
	if p.matchType(models.TokenTypeEq) {
		if p.isType(models.TokenTypeDefault) {
			return setting, p.expectedError("setting value")
		}
		setting.Value, err = p.parseExpression()
		if err != nil {
			return setting, err
		}
	}
	for {
		keyword := ast.ClickHouseRoleSettingKeyword(p.wordAt(0))
		if keyword == "" {
			break
		}
		p.advance()
		option := ast.ClickHouseRoleSettingOption{Keyword: keyword}
		if keyword == "MIN" || keyword == "MAX" {
			option.Equals = p.matchType(models.TokenTypeEq)
			option.Value, err = p.parseExpression()
			if err != nil {
				return setting, err
			}
		}
		setting.Options = append(setting.Options, option)
	}
	if setting.Value == nil && len(setting.Options) == 0 {
		return setting, p.expectedError("setting value or constraint")
	}
	return setting, nil
}

// The general ALTER ROLE utility fallback can keep an arbitrary tail.
func (p *Parser) hasForeignRoleSettings() bool {
	for i := p.currentPos + 2; i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return false
		}
		switch p.utilityWord(i) {
		case "SETTINGS":
			if p.tokenIsEq(i + 2) {
				return true
			}
			switch p.utilityWord(i + 1) {
			case "NONE", "PROFILE":
				return true
			}
			fallthrough
		case "SETTING", "PROFILE", "PROFILES":
			switch p.utilityWord(i - 1) {
			case "ADD", "MODIFY", "DROP", "ALL":
				return true
			}
		}
	}
	return false
}
