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
	"strings"
)

func writeTSQLExecArgs(buf *bytes.Buffer, args []*ExecArg) {
	first := true
	for _, arg := range args {
		if arg == nil {
			continue
		}
		if !first {
			buf.WriteString(", ")
		}
		first = false
		writeTSQLExecArg(buf, arg)
	}
}

// SQL returns EXEC or EXECUTE, preserving its recorded spelling.
func (s *ExecStatement) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	if s.Keyword == "" {
		buf.WriteString("EXEC")
	} else {
		buf.WriteString(s.Keyword)
	}
	standaloneAs := s.As != "" && s.Module.Name == "" && s.ModuleVar == "" && len(s.Dynamic) == 0 && s.ReturnVar == ""
	if !standaloneAs {
		buf.WriteByte(' ')
	}
	if s.ReturnVar != "" {
		buf.WriteString(s.ReturnVar)
		buf.WriteString(" = ")
	}
	switch {
	case len(s.Dynamic) > 0:
		buf.WriteByte('(')
		for i, operand := range s.Dynamic {
			if i > 0 {
				buf.WriteString(" + ")
			}
			writeExpr(buf, operand)
		}
		if len(s.DynamicArgs) > 0 {
			buf.WriteString(", ")
			writeTSQLExecArgs(buf, s.DynamicArgs)
		}
		buf.WriteByte(')')
	case s.ModuleVar != "":
		buf.WriteString(s.ModuleVar)
	case !standaloneAs:
		writeQualifiedNameDots(buf, s.Module.Name, s.Module.Quote, s.Module.NameDots())
	}
	if len(s.Args) > 0 {
		buf.WriteByte(' ')
		writeTSQLExecArgs(buf, s.Args)
	}
	if s.As != "" {
		buf.WriteString(" AS ")
		buf.WriteString(s.As)
		buf.WriteString(" = ")
		buf.WriteByte('\'')
		buf.WriteString(strings.ReplaceAll(s.AsName, "'", "''"))
		buf.WriteByte('\'')
	}
	if s.AtServer != "" {
		buf.WriteString(" AT ")
		writeTSQLExecServer(buf, s.AtServer)
	}
	if s.AtSource != "" {
		buf.WriteString(" AT DATA_SOURCE ")
		writeTSQLExecServer(buf, s.AtSource)
	}
	if s.Options != "" {
		buf.WriteByte(' ')
		if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(s.Options)), "WITH ") {
			buf.WriteString("WITH ")
		}
		buf.WriteString(s.Options)
	}
	return buf.String()
}

// Parsed AT names retain delimiters because ExecStatement has no NameQuote
// field for these names. Hand-built undelimited names use normal quoting.
func writeTSQLExecServer(buf *bytes.Buffer, name string) {
	if tsqlCursorQuotedName(name) {
		buf.WriteString(name)
		return
	}
	writeQualifiedName(buf, name)
}

// SQL returns one positional or named EXEC argument.
func (s *ExecArg) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	writeTSQLExecArg(buf, s)
	return buf.String()
}

func writeTSQLExecArg(buf *bytes.Buffer, s *ExecArg) {
	if s.Name != "" {
		buf.WriteString(s.Name)
		buf.WriteString(" = ")
	}
	if s.Default {
		buf.WriteString("DEFAULT")
	} else {
		writeExpr(buf, s.Value)
	}
	if s.Output {
		buf.WriteString(" OUTPUT")
	}
}

// SQL returns OPEN, FETCH, CLOSE, or DEALLOCATE.
func (s *CursorOpStatement) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	buf.WriteString(s.Op)
	buf.WriteByte(' ')
	if strings.EqualFold(s.Op, "FETCH") {
		if s.FetchDir != "" {
			buf.WriteString(s.FetchDir)
			buf.WriteByte(' ')
		}
		if s.Offset != nil {
			writeExpr(buf, s.Offset)
			buf.WriteByte(' ')
		}
		buf.WriteString("FROM ")
	}
	if s.Global {
		buf.WriteString("GLOBAL ")
	}
	writeTSQLCursorName(buf, s.Cursor)
	if len(s.Into) > 0 {
		buf.WriteString(" INTO ")
		buf.WriteString(strings.Join(s.Into, ", "))
	}
	return buf.String()
}

// SQL returns BREAK.
func (s *BreakStatement) SQL() string {
	if s == nil {
		return ""
	}
	if s.Label != "" {
		return s.TokenLiteral() + " " + s.Label
	}
	return s.TokenLiteral()
}

// SQL returns CONTINUE.
func (s *ContinueStatement) SQL() string {
	if s == nil {
		return ""
	}
	if s.Label != "" {
		return s.TokenLiteral() + " " + s.Label
	}
	return s.TokenLiteral()
}

// SQL returns GOTO and its label.
func (s *GotoStatement) SQL() string {
	if s == nil {
		return ""
	}
	return "GOTO " + s.Label
}

// SQL returns a label definition.
func (s *LabelStatement) SQL() string {
	if s == nil {
		return ""
	}
	return s.Name + ":"
}

// SQL returns CREATE, CREATE OR ALTER, or ALTER with a routine body.
func (s *CreateRoutineStatement) SQL() string {
	if s == nil {
		return ""
	}
	if s.BigQuery != nil {
		return s.RenderSQL(DDLStyle{})
	}
	buf := getBuf()
	defer putBuf(buf)
	writeTSQLRoutine(buf, s, nil, 0)
	return buf.String()
}

// writeTSQLRoutine writes the SQL() of a routine. With lay, it records the
// lines of its layout at depth: the header up to its last clause, AS (with
// EXTERNAL NAME), and the body statements, all at depth.
func writeTSQLRoutine(buf *bytes.Buffer, s *CreateRoutineStatement, lay *tsqlLayout, depth int) {
	start := buf.Len()
	switch {
	case s.Alter:
		buf.WriteString("ALTER ")
	case s.OrAlter:
		buf.WriteString("CREATE OR ALTER ")
	default:
		buf.WriteString("CREATE ")
	}
	keyword := s.Keyword
	if keyword == "" {
		keyword = s.Kind
	}
	buf.WriteString(keyword)
	buf.WriteByte(' ')
	writeQualifiedNameDots(buf, s.Name.Name, s.Name.Quote, s.Name.NameDots())
	function := strings.EqualFold(s.Kind, "FUNCTION") || strings.EqualFold(keyword, "FUNCTION")
	parens := function || s.ParamsParens && len(s.Params) > 0
	if !function && len(s.Params) > 0 {
		buf.WriteByte(' ')
	}
	if parens {
		buf.WriteByte('(')
	}
	first := true
	for _, param := range s.Params {
		if param == nil {
			continue
		}
		if !first {
			buf.WriteString(", ")
		}
		first = false
		param.writeSQL(buf)
	}
	if parens {
		buf.WriteByte(')')
	}
	if s.Header != "" {
		buf.WriteByte(' ')
		buf.WriteString(s.Header)
	}
	lay.header(depth, start, buf.Len())
	if s.External != "" {
		buf.WriteByte(' ')
		start = buf.Len()
		buf.WriteString("AS EXTERNAL NAME ")
		buf.WriteString(s.External)
		lay.header(depth, start, buf.Len())
		return
	}
	if !function || !s.OmitAs {
		as := "AS"
		if !function && tsqlBodyRunsPastBlock(s.Body, &s.BodyUnterminated) {
			as = "AS;"
		}
		buf.WriteByte(' ')
		buf.WriteString(as)
		lay.keyword(depth, as)
	}
	writeTSQLBodyIn(buf, s.Body, &s.BodyUnterminated, lay, depth)
}

// SQL returns a routine parameter and its modifiers.
func (s *RoutineParam) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf)
	return buf.String()
}

func (s *RoutineParam) writeSQL(buf *bytes.Buffer) {
	if s.Mode != "" {
		buf.WriteString(s.Mode)
		buf.WriteByte(' ')
	}
	buf.WriteString(s.Name)
	buf.WriteByte(' ')
	buf.WriteString(s.DataType)
	if s.Varying {
		buf.WriteString(" VARYING")
	}
	switch {
	case s.NotNull:
		buf.WriteString(" NOT NULL")
	case s.Null:
		buf.WriteString(" NULL")
	}
	if s.Default != nil {
		buf.WriteString(" = ")
		writeExpr(buf, s.Default)
	}
	switch {
	case s.Output && s.Out:
		buf.WriteString(" OUT")
	case s.Output:
		buf.WriteString(" OUTPUT")
	}
	if s.ReadOnly {
		buf.WriteString(" READONLY")
	}
}
