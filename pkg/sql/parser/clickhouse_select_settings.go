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

// Package parser - clickhouse_select_settings.go
// ClickHouse query-level SETTINGS clause on SELECT:
//
//	SELECT ... SETTINGS name = expr [, name = expr]... [FORMAT <name>]

package parser

import (
	"fmt"
	"slices"
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// parseTrailingSelectSettings parses a ClickHouse trailing SETTINGS clause and
// stores it on the rightmost SelectStatement of stmt (for a set operation the
// clause syntactically follows the last operand). The current token must be
// SETTINGS.
func (p *Parser) parseTrailingSelectSettings(stmt ast.Statement) error {
	loc := p.currentLocation()
	settings, err := p.parseQuerySettingsList()
	if err != nil {
		return err
	}
	target := rightmostSelect(stmt)
	if target == nil {
		return goerrors.InvalidSyntaxError("SETTINGS must follow a SELECT", loc, "")
	}
	if len(target.Settings) == 0 {
		target.Settings = settings
	} else { // SETTINGS may be written again after FORMAT; both lists apply
		target.Settings = append(target.Settings, settings...)
	}
	// Trailing output-format hint: SETTINGS ... FORMAT <name>. Format names
	// may tokenize as keywords or literals (Values, Null), so any word token
	// is accepted, using the same rule as setting names. A name is required.
	if !p.isStringLiteral() && strings.EqualFold(p.currentToken.Token.Value, "FORMAT") {
		p.advance() // FORMAT
		if !p.isQuerySettingName() || ast.FormatNameText(p.currentToken.Token.Value) == "" {
			return p.expectedError("format name after FORMAT")
		}
		target.EnsureExtras().OutputFormat = p.currentToken.Token.Value
		p.advance() // format name
	}
	return nil
}

// clickHouseQueryTail reads the SETTINGS and FORMAT after a parenthesized
// query, where they apply to the whole query: (SELECT 1) UNION ALL (SELECT 2)
// SETTINGS a = 1. A statement that reads its own suffix after the query keeps
// a single SELECT that already has settings unchanged.
func (p *Parser) clickHouseQueryTail(stmt ast.Statement) error {
	op, ok := stmt.(*ast.SetOperation)
	if !ok {
		return nil
	}
	var err error
	if op.Tail == nil {
		op.Tail = &ast.QueryTail{}
	}
	if p.isSettingsKeyword() {
		p.marks |= markSourceForms
		if op.Tail.Settings, err = p.parseQuerySettingsList(); err != nil {
			return err
		}
	}
	if p.isFormatClauseStart() {
		p.marks |= markSourceForms
		op.Tail.OutputFormat = p.parseFormatClause()
		if len(op.Tail.Settings) == 0 && p.isSettingsKeyword() { // FORMAT f SETTINGS a = 1
			op.Tail.Settings, err = p.parseQuerySettingsList()
		}
	}
	return err
}

// clickHouseParenSelectTail reads the SETTINGS and FORMAT after (SELECT ...),
// which are written after the parentheses again (SelectExtras.Parens).
func (p *Parser) clickHouseParenSelectTail(sel *ast.SelectStatement) error {
	x := sel.DialectExtras()
	if len(sel.Settings) > 0 || x.OutputFormat != "" || x.Parens == 0 {
		return p.expectedError("end of query after a parenthesized query with its own suffix")
	}
	var err error
	if p.isSettingsKeyword() {
		if sel.Settings, err = p.parseQuerySettingsList(); err != nil {
			return err
		}
	}
	if p.isFormatClauseStart() {
		sel.EnsureExtras().OutputFormat = p.parseFormatClause()
	}
	return nil
}

// parseQuerySettingsList parses "SETTINGS name = expr [, name = expr]...".
// The current token must be SETTINGS. Setting names may tokenize as keywords
// (limit, final), so any non-string token starting with a letter or '_' is
// accepted as a name.
func (p *Parser) parseQuerySettingsList() ([]ast.QuerySetting, error) {
	return p.querySettings(false)
}

// querySettings is parseQuerySettingsList. In an action of ALTER TABLE, a
// comma that no other setting follows starts the next action.
func (p *Parser) querySettings(action bool) ([]ast.QuerySetting, error) {
	p.advance() // SETTINGS

	var few [4]ast.QuerySetting // most lists are short: one allocation of their size
	settings := few[:0]
	for {
		if !p.isQuerySettingName() {
			return nil, p.expectedError("setting name")
		}
		pos := p.currentLocation()
		name := p.currentToken.Token.Value
		p.advance()

		if !p.isType(models.TokenTypeEq) {
			return nil, p.expectedError("=")
		}
		p.advance()

		value, err := p.parseClickHouseSettingValue()
		if err != nil {
			return nil, goerrors.InvalidSyntaxError(
				fmt.Sprintf("failed to parse SETTINGS value for %s: %v", name, err),
				p.currentLocation(),
				"",
			).WithCause(err)
		}
		settings = append(settings, ast.QuerySetting{Name: name, Value: value, Pos: pos})

		if !p.isType(models.TokenTypeComma) || action && p.peekTypeAt(2) != models.TokenTypeEq {
			break
		}
		p.advance() // ,
	}

	// A trailing FORMAT <name> is parsed by the caller
	// (parseTrailingSelectSettings stores it on the SELECT).
	return slices.Clone(settings), nil
}

// isQuerySettingName reports whether the current token can name a ClickHouse
// setting: an identifier, or a keyword-like token (limit, final, ...) whose
// text starts with an ASCII letter or '_'.
func (p *Parser) isQuerySettingName() bool {
	if p.isIdentifier() {
		return true
	}
	if p.isStringLiteral() {
		return false
	}
	v := p.currentToken.Token.Value
	if v == "" {
		return false
	}
	c := v[0]
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// rightmostSelect returns the last SelectStatement operand of stmt, walking
// down the right side of nested set operations, or nil if there is none.
func rightmostSelect(stmt ast.Statement) *ast.SelectStatement {
	for {
		so, ok := stmt.(*ast.SetOperation)
		if !ok {
			break
		}
		stmt = so.Right
	}
	sel, ok := stmt.(*ast.SelectStatement)
	if !ok {
		return nil
	}
	return sel
}
