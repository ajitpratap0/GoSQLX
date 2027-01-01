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

// SQLServerGraphMatch is MATCH with a SHORTEST_PATH or LAST_NODE pattern.
type SQLServerGraphMatch struct {
	Patterns []SQLServerGraphPattern
	Pos      models.Location
}

// SQLServerGraphPattern is a fixed-length path, a shortest path, or a
// comparison of two LAST_NODE values. MATCH joins patterns with AND.
type SQLServerGraphPattern struct {
	Path      SQLServerGraphPath
	Shortest  *SQLServerShortestPath
	EqualLast *SQLServerGraphNode
}

// SQLServerGraphPath contains a sequence of nodes connected by directed edges.
// A repeating path may start or end in an edge.
type SQLServerGraphPath struct {
	First *SQLServerGraphNode
	Hops  []SQLServerGraphHop
}

// SQLServerGraphNode names a table alias, optionally wrapped in LAST_NODE.
type SQLServerGraphNode struct {
	Alias *Identifier
	Last  bool
}

// SQLServerGraphHop is -(edge)-> node or <-(edge)- node.
type SQLServerGraphHop struct {
	Edge    *Identifier
	To      *SQLServerGraphNode
	Reverse bool
}

// SQLServerShortestPath repeats a graph segment at least once. MaxHops
// distinguishes a bounded {1, n} repetition from an unbounded +.
type SQLServerShortestPath struct {
	Anchor      *SQLServerGraphNode
	Repeat      SQLServerGraphPath
	AnchorAfter bool
	LowerBound  string
	MaxHops     *LiteralValue
}

func (m *SQLServerGraphMatch) expressionNode()     {}
func (m SQLServerGraphMatch) TokenLiteral() string { return "MATCH" }
func (m SQLServerGraphMatch) Children() []Node {
	var out []Node
	m.visitExpressions(func(e Expression) { out = append(out, e) })
	return out
}

func (m *SQLServerGraphMatch) visitExpressions(visit func(Expression)) {
	for i := range m.Patterns {
		p := &m.Patterns[i]
		if s := p.Shortest; s != nil {
			s.Anchor.visitAlias(visit)
			s.Repeat.visitExpressions(visit)
			if s.MaxHops != nil {
				visit(s.MaxHops)
			}
		} else {
			p.Path.visitExpressions(visit)
			p.EqualLast.visitAlias(visit)
		}
	}
}

func (p *SQLServerGraphPath) visitExpressions(visit func(Expression)) {
	p.First.visitAlias(visit)
	for _, h := range p.Hops {
		if h.Edge != nil {
			visit(h.Edge)
		}
		h.To.visitAlias(visit)
	}
}

func (n *SQLServerGraphNode) visitAlias(visit func(Expression)) {
	if n != nil && n.Alias != nil {
		visit(n.Alias)
	}
}

func (m *SQLServerGraphMatch) SQL() string { return m.GraphMatchSQL(DDLStyle{}) }

// GraphMatchSQL writes the graph predicate using the formatter's style.
func (m *SQLServerGraphMatch) GraphMatchSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	m.writeMatchSQL(buf, st)
	return buf.String()
}

func (m *SQLServerGraphMatch) writeSQL(buf *bytes.Buffer) {
	m.writeMatchSQL(buf, DDLStyle{})
}

func (m *SQLServerGraphMatch) writeMatchSQL(buf *bytes.Buffer, st DDLStyle) {
	buf.WriteString(st.kw("MATCH"))
	buf.WriteByte('(')
	for i, p := range m.Patterns {
		if i > 0 {
			buf.WriteString(st.kw(" AND "))
		}
		if p.Shortest != nil {
			p.Shortest.writeSQL(buf, st)
		} else {
			p.Path.writeSQL(buf, st)
			if p.EqualLast != nil {
				buf.WriteString(" = ")
				p.EqualLast.writeSQL(buf, st)
			}
		}
	}
	buf.WriteByte(')')
}

func (s *SQLServerShortestPath) writeSQL(buf *bytes.Buffer, st DDLStyle) {
	buf.WriteString(st.kw("SHORTEST_PATH"))
	buf.WriteByte('(')
	if !s.AnchorAfter {
		s.Anchor.writeSQL(buf, st)
	}
	buf.WriteByte('(')
	s.Repeat.writeSQL(buf, st)
	buf.WriteByte(')')
	if s.MaxHops == nil {
		buf.WriteByte('+')
	} else {
		buf.WriteByte('{')
		if isDigits(s.LowerBound) {
			buf.WriteString(s.LowerBound)
		} else {
			buf.WriteByte('1')
		}
		buf.WriteString(", ")
		st.writeExpr(buf, s.MaxHops)
		buf.WriteByte('}')
	}
	if s.AnchorAfter {
		s.Anchor.writeSQL(buf, st)
	}
	buf.WriteByte(')')
}

func (p *SQLServerGraphPath) writeSQL(buf *bytes.Buffer, st DDLStyle) {
	p.First.writeSQL(buf, st)
	for _, hop := range p.Hops {
		if hop.Reverse {
			buf.WriteString("<-(")
		} else {
			buf.WriteString("-(")
		}
		if hop.Edge != nil {
			writeTableAliasQ(buf, hop.Edge.Name, st.nq(hop.Edge.Quotes))
		}
		if hop.Reverse {
			buf.WriteString(")-")
		} else {
			buf.WriteString(")->")
		}
		hop.To.writeSQL(buf, st)
	}
}

func (n *SQLServerGraphNode) writeSQL(buf *bytes.Buffer, st DDLStyle) {
	if n == nil || n.Alias == nil {
		return
	}
	if n.Last {
		buf.WriteString(st.kw("LAST_NODE"))
		buf.WriteByte('(')
	}
	writeTableAliasQ(buf, n.Alias.Name, st.nq(n.Alias.Quotes))
	if n.Last {
		buf.WriteByte(')')
	}
}
