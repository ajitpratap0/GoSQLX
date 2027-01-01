// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

// RedshiftIAMGrantStatement applies schema or external table privileges to
// IAM role principals. Revoke switches TO to FROM.
type RedshiftIAMGrantStatement struct {
	Revoke, GrantOptionFor, WithGrantOption bool
	Privileges                              []string
	ObjectKind                              string // SCHEMA or EXTERNAL TABLE
	Objects                                 []ObjectName
	Roles                                   []*LiteralValue
	Cascade, Restrict                       bool
}

func (*RedshiftIAMGrantStatement) statementNode() {}
func (s *RedshiftIAMGrantStatement) TokenLiteral() string {
	if s.Revoke {
		return "REVOKE"
	}
	return "GRANT"
}
func (s *RedshiftIAMGrantStatement) Children() []Node {
	nodes := make([]Node, 0, len(s.Roles))
	for _, role := range s.Roles {
		nodes = append(nodes, role)
	}
	return nodes
}
func (s *RedshiftIAMGrantStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }
func (s *RedshiftIAMGrantStatement) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, s.TokenLiteral()+" ")
	if s.GrantOptionFor {
		st.writeKw(buf, "GRANT OPTION FOR ")
	}
	for i, privilege := range s.Privileges {
		if i > 0 {
			buf.WriteString(", ")
		}
		switch privilege {
		case "ALL", "ALL PRIVILEGES", "CREATE", "USAGE", "ALTER", "DROP", "SELECT", "INSERT", "UPDATE", "DELETE", "REFERENCES":
			st.writeKw(buf, privilege)
		}
	}
	switch s.ObjectKind {
	case "SCHEMA", "EXTERNAL TABLE":
		st.writeKw(buf, " ON "+s.ObjectKind+" ")
	}
	for i, name := range s.Objects {
		if i > 0 {
			buf.WriteString(", ")
		}
		writeQualifiedNameDots(buf, name.Name, st.nq(name.Quote), name.NameDots())
	}
	if s.Revoke {
		st.writeKw(buf, " FROM ")
	} else {
		st.writeKw(buf, " TO ")
	}
	for i, role := range s.Roles {
		if i > 0 {
			buf.WriteString(", ")
		}
		st.writeKw(buf, "IAM_ROLE ")
		st.writeExpr(buf, role)
	}
	switch {
	case s.WithGrantOption:
		st.writeKw(buf, " WITH GRANT OPTION")
	case s.Cascade:
		st.writeKw(buf, " CASCADE")
	case s.Restrict:
		st.writeKw(buf, " RESTRICT")
	}
	return buf.String()
}
