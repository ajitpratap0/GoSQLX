// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package ast

import "bytes"

// StageLocation is a Snowflake stage in FROM or JOIN. Parts are the optional
// database and schema followed by the stage (or the table after %).
type StageLocation struct {
	Parts   []Ident
	Table   bool   // % before the last part
	User    bool   // ~ instead of a name
	Path    string // includes the slash, which can appear without a path
	Quoted  bool   // single quotes around the whole location
	Options []*NamedArgument
}

func (*StageLocation) TokenLiteral() string { return "@" }

func (s *StageLocation) Children() []Node {
	nodes := make([]Node, 0, len(s.Parts)+len(s.Options))
	for i := range s.Parts {
		nodes = append(nodes, &s.Parts[i])
	}
	for _, option := range s.Options {
		nodes = append(nodes, option)
	}
	return nodes
}

// ValidBareStagePart reports whether an undelimited stage identifier is safe.
func ValidBareStagePart(s string) bool { return s != "" && isBareNameChars(s, false) }

// ValidBareStagePath reports whether the path can be written without enclosing
// the location in a string literal.
func ValidBareStagePath(path string) bool {
	return len(path) > 0 && path[0] == '/' && isStageReference("@"+path)
}

func (s *StageLocation) SQL() string {
	return s.RenderSQL(DDLStyle{})
}

// RenderSQL renders a stage and its named options in the enclosing style.
func (s *StageLocation) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf, st)
	return buf.String()
}

func (s *StageLocation) writeSQL(buf *bytes.Buffer, st DDLStyle) {
	if s.Quoted {
		loc := getBuf()
		defer putBuf(loc)
		s.writeLocation(loc)
		writeStringLiteral(buf, loc.String())
	} else {
		s.writeLocation(buf)
	}
	if len(s.Options) != 0 {
		buf.WriteString(" (")
		for i, option := range s.Options {
			if i != 0 {
				buf.WriteString(", ")
			}
			st.writeExpr(buf, option)
		}
		buf.WriteByte(')')
	}
}

func (s *StageLocation) writeLocation(buf *bytes.Buffer) {
	buf.WriteByte('@')
	if s.User {
		buf.WriteByte('~')
	}
	for i, part := range s.Parts {
		if i != 0 {
			buf.WriteByte('.')
		}
		if s.Table && i == len(s.Parts)-1 {
			buf.WriteByte('%')
		}
		if part.Quote == 0 && ValidBareStagePart(part.Name) {
			buf.WriteString(part.Name)
		} else {
			writeQuotedIdentifier(buf, part.Name)
		}
	}
	if s.Quoted || ValidBareStagePath(s.Path) {
		buf.WriteString(s.Path)
	}
}

func (s *StageLocation) release(mode releaseMode) {
	if s == nil {
		return
	}
	for _, option := range s.Options {
		releaseExpression(option, mode)
	}
	*s = StageLocation{}
}
