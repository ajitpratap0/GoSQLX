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

package ast

import (
	"bytes"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// ExplainMode is a ClickHouse EXPLAIN plan kind.
type ExplainMode uint8

const (
	ExplainDefault ExplainMode = iota
	ExplainAST
	ExplainSyntax
	ExplainQueryTree
	ExplainPlan
	ExplainPipeline
	ExplainEstimate
)

func (m ExplainMode) String() string {
	switch m {
	case ExplainAST:
		return "AST"
	case ExplainSyntax:
		return "SYNTAX"
	case ExplainQueryTree:
		return "QUERY TREE"
	case ExplainPlan:
		return "PLAN"
	case ExplainPipeline:
		return "PIPELINE"
	case ExplainEstimate:
		return "ESTIMATE"
	default:
		return ""
	}
}

// FunctionSettingsArgument is the trailing SETTINGS argument of a ClickHouse
// table function.
type FunctionSettingsArgument struct {
	Settings []QuerySetting
	Pos      models.Location
}

func (*FunctionSettingsArgument) expressionNode()      {}
func (*FunctionSettingsArgument) TokenLiteral() string { return "SETTINGS" }
func (a *FunctionSettingsArgument) Children() []Node   { return appendSettingValues(nil, a.Settings) }

func (a *FunctionSettingsArgument) SQL() string {
	if a == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *FunctionSettingsArgument) writeSQL(buf *bytes.Buffer) {
	buf.WriteString("SETTINGS ")
	writeQuerySettings(buf, a.Settings)
}

func explainSettingsSQL(settings []QuerySetting) string {
	buf := getBuf()
	defer putBuf(buf)
	writeQuerySettings(buf, settings)
	return buf.String()
}
