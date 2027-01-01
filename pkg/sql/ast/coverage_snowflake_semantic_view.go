// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package ast

import "bytes"

// CreateSemanticViewStatement defines Snowflake logical tables and the
// relationships and named expressions defined on those tables.
type CreateSemanticViewStatement struct {
	OrReplace     bool
	Name          ObjectName
	Tables        []SemanticViewTable
	Relationships []SemanticViewRelationship
	Facts         []SemanticViewMember
	Dimensions    []SemanticViewMember
	Metrics       []SemanticViewMember
	Comment       Expression
}

// SemanticViewTable maps a logical name to a physical table or view.
type SemanticViewTable struct {
	Alias *ObjectName
	Table ObjectName
	Keys  []TableConstraint
	SemanticViewAnnotations
}

// SemanticViewRelationship maps columns of one logical table to another.
// The target column list is optional and can come from the target's key.
type SemanticViewRelationship struct {
	Alias        *ObjectName
	Source       ObjectName
	Columns      []string
	ColumnQuotes []NameQuote
	Target       ReferenceDefinition
}

// SemanticViewMember defines one fact, dimension or metric.
type SemanticViewMember struct {
	Name  ObjectName
	Value Expression
	SemanticViewAnnotations
}

// SemanticViewAnnotations labels a logical table or member for discovery.
type SemanticViewAnnotations struct {
	Synonyms []Expression
	Comment  Expression
}

func (*CreateSemanticViewStatement) statementNode()       {}
func (*CreateSemanticViewStatement) TokenLiteral() string { return "CREATE SEMANTIC VIEW" }

func (s *CreateSemanticViewStatement) Children() []Node {
	out := []Node{&s.Name}
	for i := range s.Tables {
		out = append(out, &s.Tables[i])
	}
	for i := range s.Relationships {
		out = append(out, &s.Relationships[i])
	}
	for _, members := range [][]SemanticViewMember{s.Facts, s.Dimensions, s.Metrics} {
		for i := range members {
			out = append(out, &members[i])
		}
	}
	return appendExprChild(out, s.Comment)
}

func (t *SemanticViewTable) TokenLiteral() string { return t.Table.Name }

func (t *SemanticViewTable) Children() []Node {
	var out []Node
	if t.Alias != nil {
		out = append(out, t.Alias)
	}
	out = append(out, &t.Table)
	for i := range t.Keys {
		out = append(out, &t.Keys[i])
	}
	return t.appendAnnotations(out)
}

func (r *SemanticViewRelationship) TokenLiteral() string { return r.Source.Name }

func (r *SemanticViewRelationship) Children() []Node {
	if r.Alias != nil {
		return []Node{r.Alias, &r.Source, &r.Target}
	}
	return []Node{&r.Source, &r.Target}
}

func (m *SemanticViewMember) TokenLiteral() string { return m.Name.Name }

func (m *SemanticViewMember) Children() []Node {
	out := appendExprChild([]Node{&m.Name}, m.Value)
	return m.appendAnnotations(out)
}

func (a *SemanticViewAnnotations) appendAnnotations(out []Node) []Node {
	out = appendExprChildren(out, a.Synonyms)
	return appendExprChild(out, a.Comment)
}

func (s *CreateSemanticViewStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *CreateSemanticViewStatement) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, "CREATE ")
	if s.OrReplace {
		st.writeKw(buf, "OR REPLACE ")
	}
	st.writeKw(buf, "SEMANTIC VIEW ")
	writeSemanticName(buf, &s.Name, st)
	writeSemanticList(buf, st, "TABLES", s.Tables, (*SemanticViewTable).writeSQL)
	writeSemanticList(buf, st, "RELATIONSHIPS", s.Relationships, (*SemanticViewRelationship).writeSQL)
	writeSemanticList(buf, st, "FACTS", s.Facts, (*SemanticViewMember).writeSQL)
	writeSemanticList(buf, st, "DIMENSIONS", s.Dimensions, (*SemanticViewMember).writeSQL)
	writeSemanticList(buf, st, "METRICS", s.Metrics, (*SemanticViewMember).writeSQL)
	if s.Comment != nil {
		buf.WriteString(st.sep())
		st.writeKw(buf, "COMMENT = ")
		st.writeExpr(buf, s.Comment)
	}
	return buf.String()
}

func writeSemanticList[T any](buf *bytes.Buffer, st DDLStyle, word string, items []T, write func(*T, *bytes.Buffer, DDLStyle)) {
	if len(items) == 0 {
		return
	}
	buf.WriteString(st.sep())
	st.writeKw(buf, word)
	buf.WriteString(" (")
	for i := range items {
		if i != 0 {
			buf.WriteString(", ")
		}
		write(&items[i], buf, st)
	}
	buf.WriteByte(')')
}

func (t *SemanticViewTable) writeSQL(buf *bytes.Buffer, st DDLStyle) {
	writeSemanticAlias(buf, t.Alias, st)
	writeSemanticName(buf, &t.Table, st)
	for i := range t.Keys {
		key := &t.Keys[i]
		if key.Type == "PRIMARY KEY" || key.Type == "UNIQUE" {
			st.writeKw(buf, " "+key.Type)
			writeSemanticColumns(buf, key.Columns, key.ColumnQuotes, st)
		}
	}
	t.writeAnnotations(buf, st)
}

func (r *SemanticViewRelationship) writeSQL(buf *bytes.Buffer, st DDLStyle) {
	writeSemanticAlias(buf, r.Alias, st)
	writeSemanticName(buf, &r.Source, st)
	writeSemanticColumns(buf, r.Columns, r.ColumnQuotes, st)
	st.writeKw(buf, " REFERENCES ")
	writeQualifiedNameDots(buf, r.Target.Table, st.nq(r.Target.TableQuote), r.Target.TableDots())
	writeSemanticColumns(buf, r.Target.Columns, r.Target.ColumnQuotes, st)
}

func (m *SemanticViewMember) writeSQL(buf *bytes.Buffer, st DDLStyle) {
	writeSemanticName(buf, &m.Name, st)
	st.writeKw(buf, " AS ")
	st.writeExpr(buf, m.Value)
	m.writeAnnotations(buf, st)
}

func writeSemanticAlias(buf *bytes.Buffer, alias *ObjectName, st DDLStyle) {
	if alias != nil {
		writeSemanticName(buf, alias, st)
		st.writeKw(buf, " AS ")
	}
}

func writeSemanticName(buf *bytes.Buffer, name *ObjectName, st DDLStyle) {
	writeQualifiedNameDots(buf, name.Name, st.nq(name.Quote), name.NameDots())
}

func writeSemanticColumns(buf *bytes.Buffer, cols []string, quotes []NameQuote, st DDLStyle) {
	if len(cols) != 0 {
		buf.WriteString(" (")
		writeColumnNameListQ(buf, cols, st.nqList(quotes, len(cols)))
		buf.WriteByte(')')
	}
}

func (a *SemanticViewAnnotations) writeAnnotations(buf *bytes.Buffer, st DDLStyle) {
	if len(a.Synonyms) != 0 {
		st.writeKw(buf, " WITH SYNONYMS = (")
		st.writeExprList(buf, a.Synonyms)
		buf.WriteByte(')')
	}
	if a.Comment != nil {
		st.writeKw(buf, " COMMENT = ")
		st.writeExpr(buf, a.Comment)
	}
}

func (s *CreateSemanticViewStatement) release(mode releaseMode) {
	for i := range s.Tables {
		s.Tables[i].SemanticViewAnnotations.release(mode)
	}
	for _, members := range [][]SemanticViewMember{s.Facts, s.Dimensions, s.Metrics} {
		for i := range members {
			releaseExpression(members[i].Value, mode)
			members[i].SemanticViewAnnotations.release(mode)
		}
	}
	releaseExpression(s.Comment, mode)
	*s = CreateSemanticViewStatement{}
}

func (a *SemanticViewAnnotations) release(mode releaseMode) {
	putExpressions(a.Synonyms, mode)
	releaseExpression(a.Comment, mode)
}
