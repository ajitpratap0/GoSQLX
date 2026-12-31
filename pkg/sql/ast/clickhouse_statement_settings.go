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

// sql_ddl_objects.go - shared SQL writers for CREATE TABLE heads and tails,
// CREATE INDEX, CREATE [MATERIALIZED] VIEW, DROP and TRUNCATE. The SQL()
// methods and the formatter both use them; DDLStyle carries the
// formatter's keyword casing and nested-node rendering.

package ast

import "bytes"

func writeStatementSettings(buf *bytes.Buffer, settings []QuerySetting, st DDLStyle) {
	if len(settings) != 0 {
		st.writeKw(buf, " SETTINGS ")
		writeDDLSettings(buf, settings, st)
	}
}

// ClickHouseStatementFormat records the placement of an output FORMAT
// relative to the SETTINGS on a statement.
type ClickHouseStatementFormat struct {
	Name           string
	BeforeSettings bool
}

func writeClickHouseStatementTail(buf *bytes.Buffer, settings []QuerySetting, format *ClickHouseStatementFormat, st DDLStyle) {
	if format != nil && format.BeforeSettings {
		writeClickHouseStatementFormat(buf, format.Name, st)
	}
	writeStatementSettings(buf, settings, st)
	if format != nil && !format.BeforeSettings {
		writeClickHouseStatementFormat(buf, format.Name, st)
	}
}

func writeClickHouseStatementFormat(buf *bytes.Buffer, name string, st DDLStyle) {
	if name = FormatNameText(name); name != "" {
		st.writeKw(buf, " FORMAT ")
		buf.WriteString(name)
	}
}

func statementSettingsSQL(settings []QuerySetting, format *ClickHouseStatementFormat, st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	writeClickHouseStatementTail(buf, settings, format, st)
	return buf.String()
}

func releaseStatementSettings(settings *[]QuerySetting, mode releaseMode) {
	for _, setting := range *settings {
		releaseExpression(setting.Value, mode)
	}
	*settings = nil
}

// ClickHouseQueryGroup preserves parentheses that delimit query SETTINGS
// within a statement, even when redundant query parentheses are normalized.
type ClickHouseQueryGroup struct {
	Query        Statement
	Parens       int
	Settings     []QuerySetting
	OutputFormat *ClickHouseStatementFormat
}

func (*ClickHouseQueryGroup) statementNode()       {}
func (*ClickHouseQueryGroup) queryExpressionNode() {}
func (*ClickHouseQueryGroup) TokenLiteral() string { return "query" }
func (g *ClickHouseQueryGroup) Children() []Node {
	var children []Node
	if g.Query != nil {
		children = append(children, g.Query)
	}
	return appendSettingValues(children, g.Settings)
}

func (g *ClickHouseQueryGroup) SQL() string { return g.RenderSQL(DDLStyle{}) }

func (g *ClickHouseQueryGroup) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	for range g.Parens {
		buf.WriteByte('(')
	}
	st.writeStmt(buf, g.Query)
	writeClickHouseStatementTail(buf, g.Settings, g.OutputFormat, st)
	for range g.Parens {
		buf.WriteByte(')')
	}
	return buf.String()
}
