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

func (p *Parser) parseClickHouseObjectName() (ast.ObjectName, error) {
	start, marked := p.currentPos, p.hasLostDelimiter
	name, quote, err := p.parseQualifiedNameQuoted()
	obj := ast.ObjectName{Name: name, Quote: quote}
	if p.hasLostDelimiter != marked {
		obj.SetNameDots(p.recoverNameDots(start))
	}
	return obj, err
}

func (p *Parser) parseClickHouseNestedColumnDef(op *ast.AlterTableOperation) error {
	name, err := p.parseClickHouseObjectName()
	if err != nil {
		return err
	}
	// The regular column parser reads the last name part and then the
	// definition. Store the whole path on the definition it returns.
	p.seek(p.currentPos - 1)
	col, err := p.parseColumnDef()
	if err != nil {
		return err
	}
	p.marks |= markSourceForms
	col.Name, col.NameQuote, col.NamePath = name.Name, name.Quote, true
	col.SetNameDots(name.NameDots())
	op.ColumnDef = col
	return nil
}

func (p *Parser) parseClickHouseAfterPath() *ast.ColumnPosition {
	saved := p.currentPos
	name, err := p.parseClickHouseObjectName()
	if err != nil {
		p.seek(saved)
		return nil
	}
	p.marks |= markSourceForms
	return &ast.ColumnPosition{AfterPath: &name}
}

func (p *Parser) parseClickHousePartition() (ast.Expression, ast.ClickHousePartitionMode, error) {
	p.marks |= markSourceForms
	if !p.isType(models.TokenTypeIn) || p.utilityWord(p.currentPos+1) != "PARTITION" {
		return nil, ast.CHPartitionValue, nil
	}
	p.advance() // IN
	p.advance() // PARTITION
	if p.matchType(models.TokenTypeAll) {
		return nil, ast.CHPartitionAll, nil
	}
	if p.isUnquotedWord("ID") {
		p.advance()
		if !p.isStringLiteral() {
			return nil, ast.CHPartitionID, p.expectedError("partition ID string")
		}
		return p.parseStringLiteralExpr(), ast.CHPartitionID, nil
	}
	expr, err := p.parseExpression()
	return expr, ast.CHPartitionValue, err
}

func (p *Parser) parseClickHouseAlterAction(op *ast.AlterTableOperation, verb string) (bool, error) {
	switch verb {
	case "RESET":
		if p.utilityWord(p.currentPos+1) == "SETTING" {
			p.advance()
			p.advance()
			op.Type = ast.ClickHouseAlterTable
			p.marks |= markSourceForms
			op.ClickHouse = &ast.ClickHouseAlterFields{Command: ast.CHResetTableSetting}
			names, err := p.parseClickHouseSettingNames()
			op.ClickHouse.Reset = names
			return true, err
		}
	case "APPLY":
		if p.utilityWord(p.currentPos+1) == "PATCHES" {
			p.advance()
			p.advance()
			op.Type = ast.ClickHouseAlterTable
			p.marks |= markSourceForms
			op.ClickHouse = &ast.ClickHouseAlterFields{Command: ast.CHApplyPatches}
			part, id, err := p.parseClickHousePartition()
			op.PartitionExpr, op.PartitionMode = part, id
			return true, err
		}
	case "ADD", "DROP", "CLEAR", "MATERIALIZE", "MODIFY":
		if verb == "MODIFY" && p.utilityWord(p.currentPos+1) == "SETTING" && p.clickHouseModifyTableSettingHasTail() {
			p.advance()
			op.Type = ast.ClickHouseAlterTable
			p.marks |= markSourceForms
			op.ClickHouse = &ast.ClickHouseAlterFields{Command: ast.CHModifyTableSetting}
			settings, err := p.querySettings(true)
			op.ClickHouse.Settings = settings
			return true, err
		}
		if verb == "ADD" && p.utilityWord(p.currentPos+1) == "PROJECTION" {
			return true, p.parseClickHouseAddProjection(op)
		}
		if p.utilityWord(p.currentPos+1) == "STATISTICS" && p.peekTypeAt(2) != models.TokenTypeEOF {
			return true, p.parseClickHouseAlterStatistics(op, verb)
		}
		if verb == "MODIFY" && p.utilityWord(p.currentPos+1) == "COLUMN" {
			if command := p.clickHouseModifyColumnCommand(); command != "" {
				return true, p.parseClickHouseModifyColumn(op, command)
			}
		}
	}
	return false, nil
}

// clickHouseModifyColumnCommand recognizes the subaction after a column
// name (including a Nested path), leaving the cursor at MODIFY.
func (p *Parser) clickHouseModifyColumnCommand() string {
	i := p.currentPos + 2
	if p.utilityWord(i) == "IF" && p.utilityWord(i+1) == "EXISTS" {
		i += 2
	}
	for i+1 < len(p.tokens) && p.tokens[i+1].Token.Type == models.TokenTypePeriod {
		i += 2
	}
	switch command := p.utilityWord(i + 1); command {
	case "REMOVE":
		return command
	case "MODIFY", "RESET":
		if w := p.utilityWord(i + 2); w == "SETTING" || w == "SETTINGS" {
			return command
		}
	}
	return ""
}

func (p *Parser) parseClickHouseModifyColumn(op *ast.AlterTableOperation, command string) error {
	p.advance() // MODIFY
	p.advance() // COLUMN
	if p.isType(models.TokenTypeIf) && p.peekValueIs(1, "EXISTS") {
		op.IfExists = true
		p.advance()
		p.advance()
	}
	column, err := p.parseClickHouseObjectName()
	if err != nil {
		return err
	}
	p.advance() // REMOVE, MODIFY or RESET
	op.Type = ast.ClickHouseAlterTable
	p.marks |= markSourceForms
	op.ClickHouse = &ast.ClickHouseAlterFields{Column: &column}
	x := op.ClickHouse
	switch command {
	case "REMOVE":
		x.Command = ast.CHRemoveColumnProperty
		x.Property = ast.ClickHouseRemovableColumnProperty(p.utilityWord(p.currentPos))
		if x.Property == "" {
			return p.expectedError("column property to remove")
		}
		p.advance()
	case "MODIFY":
		x.Command = ast.CHModifyColumnSetting
		x.PluralSettings = p.isUnquotedWord("SETTINGS")
		x.Settings, err = p.parseQuerySettingsList()
	case "RESET":
		x.Command = ast.CHResetColumnSetting
		x.PluralSettings = p.isUnquotedWord("SETTINGS")
		p.advance()
		x.Reset, err = p.parseClickHouseSettingNames()
	}
	return err
}

func (p *Parser) parseClickHouseSettingNames() ([]ast.ObjectName, error) {
	var names []ast.ObjectName
	for {
		name, err := p.parseClickHouseObjectName()
		if err != nil {
			return nil, err
		}
		names = append(names, name)
		if !p.matchType(models.TokenTypeComma) {
			return names, nil
		}
	}
}

func (p *Parser) parseClickHouseAlterStatistics(op *ast.AlterTableOperation, verb string) error {
	p.advance() // ADD, DROP, CLEAR, MATERIALIZE or MODIFY
	p.advance() // STATISTICS
	op.Type = ast.ClickHouseAlterTable
	p.marks |= markSourceForms
	op.ClickHouse = &ast.ClickHouseAlterFields{}
	x := op.ClickHouse
	switch verb {
	case "ADD":
		x.Command = ast.CHAddStatistics
		if p.utilityWord(p.currentPos) == "IF" && p.utilityWord(p.currentPos+1) == "NOT" && p.utilityWord(p.currentPos+2) == "EXISTS" {
			op.IfNotExists = true
			p.advance()
			p.advance()
			p.advance()
		}
	case "MODIFY":
		x.Command = ast.CHModifyStatistics
	default:
		switch verb {
		case "DROP":
			x.Command = ast.CHDropStatistics
		case "CLEAR":
			x.Command = ast.CHClearStatistics
		case "MATERIALIZE":
			x.Command = ast.CHMaterializeStatistics
		}
		if p.utilityWord(p.currentPos) == "IF" && p.utilityWord(p.currentPos+1) == "EXISTS" {
			op.IfExists = true
			p.advance()
			p.advance()
		}
	}
	var err error
	if verb != "ADD" && verb != "MODIFY" && p.matchType(models.TokenTypeAll) {
		x.AllStatistics = true
	} else if x.Columns, err = p.parseClickHouseSettingNames(); err != nil {
		return err
	}
	if x.Command == ast.CHAddStatistics || x.Command == ast.CHModifyStatistics {
		if !p.isUnquotedWord("TYPE") {
			return p.expectedError("TYPE")
		}
		p.advance()
		x.Statistics, err = p.parseClickHouseStatisticsTypes()
		return err
	}
	if x.Command == ast.CHClearStatistics || x.Command == ast.CHMaterializeStatistics {
		op.PartitionExpr, op.PartitionMode, err = p.parseClickHousePartition()
	}
	return err
}

// parseClickHouseStatisticsTypes reads a nonempty list of type names with
// optional parameters, shared with CREATE TABLE column statistics.
func (p *Parser) parseClickHouseStatisticsTypes() ([]ast.Expression, error) {
	var types []ast.Expression
	for {
		if !p.isQuerySettingName() {
			return nil, p.expectedError("statistics type")
		}
		name := p.currentColumnIdent()
		p.advance()
		var typ ast.Expression = name
		if p.isType(models.TokenTypeLParen) {
			fn, err := p.parseFunctionCall(name.Name)
			if err != nil {
				return nil, err
			}
			fn.NameQuote = name.Quotes
			typ = fn
		}
		types = append(types, typ)
		if !p.matchType(models.TokenTypeComma) {
			return types, nil
		}
	}
}

func (p *Parser) parseClickHouseModifyNestedColumn(op *ast.AlterTableOperation) (*ast.AlterTableOperation, error) {
	if err := p.parseClickHouseNestedColumnDef(op); err != nil {
		return nil, err
	}
	op.ColumnPosition = p.parseAlterColumnPosition()
	return op, nil
}

func (p *Parser) clickHouseDropPathAhead() bool {
	if p.peekTypeAt(1) == models.TokenTypePeriod {
		return true
	}
	return p.isType(models.TokenTypeIf) && p.peekValueIs(1, "EXISTS") && p.peekTypeAt(3) == models.TokenTypePeriod
}

func (p *Parser) parseClickHouseDropNestedColumn(op *ast.AlterTableOperation) (*ast.AlterTableOperation, error) {
	if p.matchType(models.TokenTypeIf) {
		p.advance() // EXISTS, checked by clickHouseDropPathAhead
		op.IfExists = true
	}
	column, err := p.parseClickHouseObjectName()
	if err != nil {
		return nil, err
	}
	op.Type = ast.ClickHouseAlterTable
	p.marks |= markSourceForms
	op.ClickHouse = &ast.ClickHouseAlterFields{Command: ast.CHDropNestedColumn, Column: &column}
	return op, nil
}

func (p *Parser) clickHouseModifyTableSettingHasTail() bool {
	// Wrapped actions are a ClickHouse form on their own. A plain
	// MODIFY SETTING retains its existing representation.
	return p.currentPos > 0 && p.tokens[p.currentPos-1].Token.Type == models.TokenTypeLParen ||
		p.topLevelWord(p.currentPos+2, "SETTINGS") >= 0
}

// Checked utility actions retain their existing AST. Stop the utility
// reader before the structured query output tail, when present.
func (p *Parser) clickHouseGenericActionEnd(end int) int {
	if i := p.topLevelWord(p.currentPos, "SETTINGS"); i >= 0 && i < end && p.tokenIsEq(i+2) {
		if i > p.currentPos+1 && p.utilityWord(i-2) == "FORMAT" {
			return i - 2
		}
		return i
	}
	return end
}
