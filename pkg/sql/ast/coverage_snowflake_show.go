// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");

package ast

import "github.com/ajitpratap0/GoSQLX/pkg/models"

// SnowflakeShowTablesStatement displays tables with Snowflake filters, scope and pagination.
type SnowflakeShowTablesStatement struct {
	Pos            models.Location
	Terse, History bool
	Like           Expression
	Scope          string // ACCOUNT, DATABASE, SCHEMA, APPLICATION, APPLICATION PACKAGE; empty before a bare ScopeName
	ScopeName      *ObjectName
	StartsWith     Expression
	Limit          Expression
	LimitFrom      Expression
}

func (*SnowflakeShowTablesStatement) statementNode()       {}
func (*SnowflakeShowTablesStatement) TokenLiteral() string { return "SHOW" }

func (o *SnowflakeShowTablesStatement) SQL() string { return o.RenderSQL(DDLStyle{}) }

func (o *SnowflakeShowTablesStatement) Children() []Node { return o.appendChildren(nil) }

func (o *SnowflakeShowTablesStatement) appendChildren(children []Node) []Node {
	children = appendExprChild(children, o.Like)
	if o.ScopeName != nil {
		children = append(children, o.ScopeName)
	}
	children = appendExprChild(children, o.StartsWith)
	children = appendExprChild(children, o.Limit)
	return appendExprChild(children, o.LimitFrom)
}

func (o *SnowflakeShowTablesStatement) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, "SHOW ")
	if o.Terse {
		st.writeKw(buf, "TERSE ")
	}
	st.writeKw(buf, "TABLES")
	if o.History {
		st.writeKw(buf, " HISTORY")
	}
	if o.Like != nil {
		st.writeKw(buf, " LIKE ")
		st.writeExpr(buf, o.Like)
	}
	switch o.Scope {
	case "ACCOUNT", "DATABASE", "SCHEMA", "APPLICATION", "APPLICATION PACKAGE":
		st.writeKw(buf, " IN "+o.Scope)
		if n := o.ScopeName; n != nil {
			buf.WriteByte(' ')
			writeQualifiedNameDots(buf, n.Name, st.nq(n.Quote), n.NameDots())
		}
	default:
		if n := o.ScopeName; n != nil {
			st.writeKw(buf, " IN ")
			writeQualifiedNameDots(buf, n.Name, st.nq(n.Quote), n.NameDots())
		}
	}
	if o.StartsWith != nil {
		st.writeKw(buf, " STARTS WITH ")
		st.writeExpr(buf, o.StartsWith)
	}
	if o.Limit != nil {
		st.writeKw(buf, " LIMIT ")
		st.writeExpr(buf, o.Limit)
		if o.LimitFrom != nil {
			st.writeKw(buf, " FROM ")
			st.writeExpr(buf, o.LimitFrom)
		}
	}
	return buf.String()
}

func (o *SnowflakeShowTablesStatement) release(mode releaseMode) {
	if o != nil {
		releaseExpression(o.Like, mode)
		releaseExpression(o.StartsWith, mode)
		releaseExpression(o.Limit, mode)
		releaseExpression(o.LimitFrom, mode)
		*o = SnowflakeShowTablesStatement{}
	}
}
