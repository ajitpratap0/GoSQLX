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

// hasStatementSettings screens the uncommon trailing clause before calling
// the setting parser. Existing dialects continue to handle their own tails.
func (p *Parser) hasStatementSettings() bool {
	return len(p.currentToken.Token.Value) == len("SETTINGS") && p.dialectTyped.SupportsStatementSettings() && p.isUnquotedWord("SETTINGS")
}

func (p *Parser) isClickHouseDeleteTargetTail() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypeOn:
		return p.dialectTyped == dialect.ClickHouse && p.utilityWord(p.currentPos+1) == "CLUSTER"
	case models.TokenTypeIn:
		return p.dialectTyped == dialect.ClickHouse && p.utilityWord(p.currentPos+1) == "PARTITION"
	}
	return false
}

func (p *Parser) parseClickHouseDeleteTargetTail(stmt *ast.DeleteStatement, x *ast.DMLTargetFields) error {
	if stmt.Alias != "" {
		return p.expectedError("table name without an alias")
	}
	opts := x.EnsureClickHouseDelete()
	var err error
	if p.matchType(models.TokenTypeOn) {
		p.advance() // CLUSTER
		opts.OnCluster, err = p.parseClickHouseNamedValue()
		if err != nil {
			return err
		}
	}
	opts.PartitionExpr, opts.PartitionMode, err = p.parseClickHousePartition()
	if err == nil && !p.isType(models.TokenTypeWhere) {
		err = p.expectedError("WHERE")
	}
	return err
}

func (p *Parser) finishClickHouseDelete(stmt *ast.DeleteStatement) (ast.Statement, error) {
	if stmt.Alias != "" || stmt.Where == nil {
		return nil, p.expectedError("a table name and WHERE before SETTINGS")
	}
	opts, err := p.parseQuerySettingsList()
	if err != nil {
		return nil, err
	}
	stmt.EnsureExtras().EnsureClickHouseDelete().Settings = opts
	return stmt, nil
}

func (p *Parser) finishClickHouseDescribe(desc *ast.DescribeStatement) (ast.Statement, error) {
	if (desc.Keyword == "DESCRIBE" || desc.Keyword == "DESC") && (desc.ObjectKind == "" || desc.ObjectKind == "TABLE") {
		if p.hasClickHouseSettingsOrFormat() {
			var err error
			desc.Settings, desc.OutputFormat, err = p.parseClickHouseStatementTail()
			if err != nil {
				return nil, err
			}
		}
	}
	return desc, nil
}

func (p *Parser) parseClickHouseInsertTail(stmt *ast.InsertStatement) error {
	if sel := rightmostSelect(stmt.Query); sel != nil && sel.Extras != nil && sel.Extras.OutputFormat != "" {
		return p.expectedError("end of INSERT SELECT after FORMAT")
	}
	settings, err := p.parseQuerySettingsList()
	if err == nil {
		stmt.EnsureExtras().TrailingSettings = settings
	}
	return err
}

// DuckDB's utility parser otherwise accepts an arbitrary DESCRIBE tail.
func (p *Parser) rejectDescribeSettings() error {
	i := p.topLevelWord(p.currentPos+1, "SETTINGS")
	if i >= 0 && i+2 < len(p.tokens) && p.tokens[i+2].Token.Type == models.TokenTypeEq {
		p.seek(i)
		return p.expectedError("end of DESCRIBE")
	}
	return nil
}

func (p *Parser) parseClickHouseViewSettings(view *ast.ViewExtras) error {
	var err error
	view.QuerySettings, view.QueryOutputFormat, err = p.parseClickHouseStatementTail()
	return err
}

func (p *Parser) hasClickHouseSettingsOrFormat() bool {
	switch len(p.currentToken.Token.Value) {
	case len("SETTINGS"):
		return p.hasStatementSettings()
	case len("FORMAT"):
		return p.dialectTyped.SupportsStatementSettings() && p.isUnquotedWord("FORMAT")
	}
	return false
}

// parseClickHouseStatementTail is for query-output statements that accept
// either ordering of SETTINGS and FORMAT. Lightweight DELETE does not.
func (p *Parser) parseClickHouseStatementTail() ([]ast.QuerySetting, *ast.ClickHouseStatementFormat, error) {
	if p.hasStatementSettings() {
		settings, err := p.parseQuerySettingsList()
		if err != nil || !p.isUnquotedWord("FORMAT") {
			return settings, nil, err
		}
		format, err := p.readClickHouseStatementFormat()
		return settings, format, err
	}
	format, err := p.readClickHouseStatementFormat()
	if err != nil || !p.hasStatementSettings() {
		return nil, format, err
	}
	format.BeforeSettings = true
	settings, err := p.parseQuerySettingsList()
	return settings, format, err
}

func (p *Parser) readClickHouseStatementFormat() (*ast.ClickHouseStatementFormat, error) {
	p.advance() // FORMAT
	name := ast.FormatNameText(p.currentToken.Token.Value)
	if name == "" || !p.isQuerySettingName() {
		return nil, p.expectedError("format name after FORMAT")
	}
	p.advance()
	return &ast.ClickHouseStatementFormat{Name: name}, nil
}

// Parentheses before a view query may enclose its own SETTINGS, in
// addition to any output settings outside those parentheses.
func (p *Parser) parseViewQuery() (ast.Statement, error) {
	if p.isType(models.TokenTypeLParen) && p.dialectTyped == dialect.ClickHouse {
		return p.parseClickHouseWrappedViewQuery()
	}
	return p.parseQueryExpression("SELECT")
}

func (p *Parser) parseClickHouseWrappedViewQuery() (ast.Statement, error) {
	err := p.enterRecursion()
	defer p.leaveRecursion()
	if err != nil {
		return nil, err
	}
	p.advance() // (
	query, err := p.parseViewQuery()
	if err != nil {
		return nil, err
	}
	var group *ast.ClickHouseQueryGroup
	if p.hasStatementSettings() {
		group = &ast.ClickHouseQueryGroup{Query: query, Parens: 1}
		group.Settings, group.OutputFormat, err = p.parseClickHouseStatementTail()
		if err != nil {
			return nil, err
		}
	} else if nested, ok := query.(*ast.ClickHouseQueryGroup); ok {
		nested.Parens++
		group = nested
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after view query")
	}
	if group != nil {
		return p.parseSetOperationChain(group, false)
	}
	return p.parseSetOperationChain(query, true)
}

func (p *Parser) clickHouseDropKind(kind string) (string, error) {
	if kind != "DROP DATABASE" && kind != "DROP DICTIONARY" {
		return "", nil
	}
	offset := 1
	if p.peekTypeAt(1) == models.TokenTypeIf && p.utilityWord(p.currentPos+2) == "EXISTS" {
		offset = 3
	}
	setting := p.topLevelWord(p.currentPos+offset+1, "SETTINGS")
	if p.dialectTyped != dialect.ClickHouse {
		if setting >= 0 && p.tokenIsEq(setting+2) {
			p.seek(setting)
			return "", p.expectedError("end of DROP")
		}
		return "", nil
	}
	if setting >= 0 || p.peekTypeAt(offset) == models.TokenTypePlaceholder ||
		p.peekTypeAt(offset+1) == models.TokenTypePeriod && p.peekTypeAt(offset+2) == models.TokenTypePlaceholder {
		return kind[len("DROP "):], nil
	}
	return "", nil
}

func clickHouseDropWithSettings(kind string) bool {
	switch kind {
	case "TABLE", "VIEW", "DATABASE", "DICTIONARY":
		return true
	}
	return false
}

func (p *Parser) finishClickHouseDrop(stmt *ast.DropStatement) (ast.Statement, error) {
	switch {
	case p.isUnquotedWord("SYNC"):
		stmt.Sync = true
		p.advance()
	case p.isUnquotedWord("NO") && p.utilityWord(p.currentPos+1) == "DELAY":
		stmt.NoDelay = true
		p.advance()
		p.advance()
	}
	if p.hasClickHouseSettingsOrFormat() {
		var err error
		stmt.Settings, stmt.OutputFormat, err = p.parseClickHouseStatementTail()
		if err != nil {
			return nil, err
		}
	}
	return stmt, nil
}

func (p *Parser) parseClickHouseInsertGroup(query ast.Statement, parens int) (*ast.ClickHouseQueryGroup, error) {
	if sel := rightmostSelect(query); sel != nil && sel.Extras != nil && sel.Extras.OutputFormat != "" {
		return nil, p.expectedError(") after INSERT SELECT FORMAT")
	}
	group := &ast.ClickHouseQueryGroup{Query: query, Parens: parens}
	var err error
	group.Settings, group.OutputFormat, err = p.parseClickHouseStatementTail()
	return group, err
}
