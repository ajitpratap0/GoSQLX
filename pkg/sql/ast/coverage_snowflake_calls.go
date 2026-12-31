// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package ast

import "bytes"

// ModelMethodCall invokes a Snowflake ML model or class instance method.
type ModelMethodCall struct {
	Model  ObjectName
	Method *FunctionCall
}

func (*ModelMethodCall) expressionNode()      {}
func (*ModelMethodCall) TokenLiteral() string { return "!" }

func (m *ModelMethodCall) Children() []Node {
	if m.Method == nil {
		return []Node{&m.Model}
	}
	return []Node{&m.Model, m.Method}
}

func (m *ModelMethodCall) SQL() string {
	if m == nil {
		return ""
	}
	b := getBuf()
	defer putBuf(b)
	m.writeSQL(b)
	return b.String()
}

func (m *ModelMethodCall) writeSQL(b *bytes.Buffer) {
	writeQualifiedNameDots(b, m.Model.Name, m.Model.Quote, m.Model.NameDots())
	b.WriteByte('!')
	m.Method.writeSQL(b)
}
