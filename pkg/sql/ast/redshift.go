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

import "strings"

// ExternalPartition holds one additional partition in a Redshift ADD list.
type ExternalPartition struct {
	Values   []Expression
	Location string
}

// RedshiftPrincipal distinguishes a user from a ROLE or PUBLIC.
type RedshiftPrincipal struct {
	Kind string
	Name ObjectName
}

// RedshiftPolicyStatement defines, attaches or detaches an RLS or masking policy.
type RedshiftPolicyStatement struct {
	Detach          bool
	Alias           ObjectName
	TableKeyword    bool
	MoreTables      []ObjectName
	MorePrincipals  []RedshiftPrincipal
	IfNotExists     bool
	Attach          bool
	Kind            string // RLS or MASKING
	Name            ObjectName
	Parameters      []*ColumnDef
	Using           Expression
	Table           ObjectName
	Columns, Inputs []ObjectName
	PrincipalKind   string // ROLE, PUBLIC, or empty for a user
	Principal       ObjectName
	Priority        string
}

func (s *RedshiftPolicyStatement) TokenLiteral() string {
	if s.Detach {
		return "DETACH"
	}
	if s.Attach {
		return "ATTACH"
	}
	return "CREATE"
}

func (s *RedshiftPolicyStatement) Children() []Node {
	out := []Node{&s.Name}
	for _, p := range s.Parameters {
		out = append(out, p)
	}
	if s.Alias.Name != "" {
		out = append(out, &s.Alias)
	}
	if s.Using != nil {
		out = append(out, s.Using)
	}
	if s.Attach || s.Detach {
		out = append(out, &s.Table)
		out = appendObjectNodes(out, s.MoreTables)
	}
	out = appendObjectNodes(out, s.Columns)
	out = appendObjectNodes(out, s.Inputs)
	if s.Principal.Name != "" {
		out = append(out, &s.Principal)
	}
	for i := range s.MorePrincipals {
		if n := &s.MorePrincipals[i].Name; n.Name != "" {
			out = append(out, n)
		}
	}
	return out
}

func appendObjectNodes(out []Node, names []ObjectName) []Node {
	for i := range names {
		out = append(out, &names[i])
	}
	return out
}

func (s *RedshiftPolicyStatement) RenderSQL(st DDLStyle) string {
	var b strings.Builder
	b.WriteString(st.kw(s.TokenLiteral() + " " + KeywordWordsText(s.Kind) + " POLICY "))
	if s.IfNotExists {
		b.WriteString(st.kw("IF NOT EXISTS "))
	}
	writeObjectName(&b, s.Name, st)
	if !s.Attach && !s.Detach {
		if len(s.Parameters) > 0 {
			b.WriteString(st.kw(" WITH ("))
			for i, p := range s.Parameters {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(ColumnDefSQL(p))
			}
			b.WriteByte(')')
		}
		if s.Alias.Name != "" {
			b.WriteString(st.kw(" AS "))
			writeObjectName(&b, s.Alias, st)
		}
		b.WriteString(st.kw(" USING ("))
		b.WriteString(st.exprText(s.Using))
		b.WriteByte(')')
		return b.String()
	}
	b.WriteString(st.kw(" ON "))
	if s.TableKeyword {
		b.WriteString(st.kw("TABLE "))
	}
	writeObjectName(&b, s.Table, st)
	if len(s.MoreTables) > 0 {
		b.WriteString(", ")
		writeObjectNames(&b, s.MoreTables, st)
	}
	if len(s.Columns) > 0 {
		b.WriteString(" (")
		writeObjectNames(&b, s.Columns, st)
		b.WriteByte(')')
	}
	if len(s.Inputs) > 0 {
		b.WriteString(st.kw(" USING ("))
		writeObjectNames(&b, s.Inputs, st)
		b.WriteByte(')')
	}
	if s.Detach {
		b.WriteString(st.kw(" FROM "))
	} else {
		b.WriteString(st.kw(" TO "))
	}
	writePrincipal(&b, st, s.PrincipalKind, s.Principal)
	for _, pr := range s.MorePrincipals {
		b.WriteString(", ")
		writePrincipal(&b, st, pr.Kind, pr.Name)
	}
	if s.Priority != "" && decimalDigits(s.Priority) {
		b.WriteString(st.kw(" PRIORITY "))
		b.WriteString(s.Priority)
	}
	return b.String()
}

func writePrincipal(b *strings.Builder, st DDLStyle, kind string, name ObjectName) {
	if kind == "PUBLIC" {
		b.WriteString(st.kw("PUBLIC"))
		return
	}
	if kind == "ROLE" {
		b.WriteString(st.kw("ROLE "))
	}
	writeObjectName(b, name, st)
}

// DatashareFunction identifies one overload by its argument types.
type DatashareFunction struct {
	Name  ObjectName
	Types []string
}

// DatashareStatement manages a share, its members and access grants.
type DatashareStatement struct {
	Verb               string
	IfExists           bool
	Name               ObjectName
	Set                bool
	Equals             bool
	ManagedByADX       bool
	IncludeNew         *bool
	Schema             ObjectName
	ViaDataCatalog     bool
	Functions          []DatashareFunction
	PublicAccessible   *bool
	Action, ObjectKind string
	Objects            []ObjectName
	RecipientKind      string
	Recipient          Expression
	OriginAccount      Expression // optional DESC DATASHARE account
	OriginNamespace    Expression // optional DESC DATASHARE namespace
}

func (s *DatashareStatement) TokenLiteral() string { return KeywordWordsText(s.Verb) }

func (s *DatashareStatement) Children() []Node {
	out := appendObjectNodes([]Node{&s.Name}, s.Objects)
	if s.Schema.Name != "" {
		out = append(out, &s.Schema)
	}
	for i := range s.Functions {
		out = append(out, &s.Functions[i].Name)
	}
	out = appendExprChild(out, s.Recipient)
	out = appendExprChild(out, s.OriginAccount)
	return appendExprChild(out, s.OriginNamespace)
}

func (s *DatashareStatement) RenderSQL(st DDLStyle) string {
	var b strings.Builder
	b.WriteString(st.kw(s.TokenLiteral()))
	if s.Recipient != nil {
		b.WriteString(st.kw(" USAGE ON"))
	}
	b.WriteString(st.kw(" DATASHARE "))
	if s.IfExists {
		b.WriteString(st.kw("IF EXISTS "))
	}
	writeObjectName(&b, s.Name, st)
	switch {
	case s.OriginNamespace != nil:
		b.WriteString(st.kw(" OF "))
		if s.OriginAccount != nil {
			b.WriteString(st.kw("ACCOUNT "))
			b.WriteString(st.exprText(s.OriginAccount))
			b.WriteByte(' ')
		}
		b.WriteString(st.kw("NAMESPACE "))
		b.WriteString(st.exprText(s.OriginNamespace))
	case s.PublicAccessible != nil || s.IncludeNew != nil:
		if s.Set {
			b.WriteString(st.kw(" SET"))
		}
		flag := s.PublicAccessible
		if s.IncludeNew != nil {
			flag = s.IncludeNew
			b.WriteString(st.kw(" INCLUDENEW"))
		} else {
			b.WriteString(st.kw(" PUBLICACCESSIBLE"))
		}
		if s.Equals {
			b.WriteString(" =")
		}
		if *flag {
			b.WriteString(st.kw(" TRUE"))
		} else {
			b.WriteString(st.kw(" FALSE"))
		}
		if s.IncludeNew != nil {
			b.WriteString(st.kw(" FOR SCHEMA "))
			writeObjectName(&b, s.Schema, st)
		}
	case s.Recipient != nil:
		if s.Verb == "GRANT" {
			b.WriteString(st.kw(" TO "))
		} else {
			b.WriteString(st.kw(" FROM "))
		}
		b.WriteString(st.kw(KeywordWordsText(s.RecipientKind) + " "))
		b.WriteString(st.exprText(s.Recipient))
		if s.ViaDataCatalog {
			b.WriteString(st.kw(" VIA DATA CATALOG"))
		}
	case s.Action != "":
		b.WriteString(st.kw(" " + KeywordWordsText(s.Action) + " " + KeywordWordsText(s.ObjectKind) + " "))
		writeObjectNames(&b, s.Objects, st)
		for i, fn := range s.Functions {
			if i != 0 {
				b.WriteString(", ")
			}
			writeObjectName(&b, fn.Name, st)
			b.WriteByte('(')
			for j, typ := range fn.Types {
				if j != 0 {
					b.WriteString(", ")
				}
				b.WriteString(QuoteDataType(typ))
			}
			b.WriteByte(')')
		}
	}
	if s.ManagedByADX {
		b.WriteString(st.kw(" MANAGEDBY ADX"))
	}
	return b.String()
}

// CreateGroupStatement assigns the initial members of a Redshift group.
type CreateGroupStatement struct {
	Name  ObjectName
	With  bool
	Users []ObjectName
}

func (*CreateGroupStatement) TokenLiteral() string { return "CREATE GROUP" }

func (s *CreateGroupStatement) Children() []Node { return appendObjectNodes([]Node{&s.Name}, s.Users) }

func (s *CreateGroupStatement) RenderSQL(st DDLStyle) string {
	var b strings.Builder
	b.WriteString(st.kw("CREATE GROUP "))
	writeObjectName(&b, s.Name, st)
	if s.With {
		b.WriteString(st.kw(" WITH"))
	}
	if len(s.Users) > 0 {
		b.WriteString(st.kw(" USER "))
		writeObjectNames(&b, s.Users, st)
	}
	return b.String()
}

// CancelStatement cancels a Redshift session query, optionally with a message.
type CancelStatement struct {
	PID     string
	Message Expression
}

func (*CancelStatement) TokenLiteral() string { return "CANCEL" }

func (s *CancelStatement) Children() []Node {
	if s.Message == nil {
		return nil
	}
	return []Node{s.Message}
}

func (s *CancelStatement) RenderSQL(st DDLStyle) string {
	sql := st.kw("CANCEL")
	if decimalDigits(s.PID) {
		sql += " " + s.PID
	}
	if s.Message != nil {
		sql += " " + st.exprText(s.Message)
	}
	return sql
}

func decimalDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(s) > 0
}

func (*RedshiftPolicyStatement) statementNode() {}

func (s *RedshiftPolicyStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (*DatashareStatement) statementNode() {}

func (s *DatashareStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (*CreateGroupStatement) statementNode() {}

func (s *CreateGroupStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (*CancelStatement) statementNode() {}

func (s *CancelStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }
