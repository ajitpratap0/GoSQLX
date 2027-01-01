// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package ast

import "strings"

// SnowflakeIdentityOptions specifies the seed and step of a column's identity
// sequence. The flags retain WITH, BY and equal signs where written.
type SnowflakeIdentityOptions struct {
	Start, Increment    string
	With, StartEquals   bool
	By, IncrementEquals bool
	Order               string
}

func (*SnowflakeIdentityOptions) expressionNode()      {}
func (*SnowflakeIdentityOptions) TokenLiteral() string { return "START" }
func (*SnowflakeIdentityOptions) Children() []Node     { return nil }

func (o *SnowflakeIdentityOptions) SQL() string {
	if o == nil || !isDigits(strings.TrimPrefix(strings.TrimPrefix(o.Start, "-"), "+")) ||
		!isDigits(strings.TrimPrefix(strings.TrimPrefix(o.Increment, "-"), "+")) {
		return ""
	}
	var b strings.Builder
	b.WriteString("START")
	if o.With {
		b.WriteString(" WITH")
	}
	if o.StartEquals {
		b.WriteString(" =")
	}
	b.WriteByte(' ')
	b.WriteString(o.Start)
	b.WriteString(" INCREMENT")
	if o.By {
		b.WriteString(" BY")
	}
	if o.IncrementEquals {
		b.WriteString(" =")
	}
	b.WriteByte(' ')
	b.WriteString(o.Increment)
	if o.Order == "ORDER" || o.Order == "NOORDER" {
		b.WriteByte(' ')
		b.WriteString(o.Order)
	}
	return b.String()
}
