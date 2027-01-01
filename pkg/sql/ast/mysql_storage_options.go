// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "bytes"

// PartitionOptions holds MySQL/MariaDB partition attributes. These
// partitions have no FROM bound, so the node shares that storage.
type PartitionOptions struct {
	Entries []TableOption
}

func (p *PartitionOptions) expressionNode()     {}
func (p PartitionOptions) TokenLiteral() string { return "PARTITION OPTIONS" }
func (p PartitionOptions) Children() []Node {
	return appendTableOptionChildren(nil, p.Entries)
}

// TableOptions returns the attributes of a MySQL/MariaDB partition.
func (p *PartitionDefinition) TableOptions() []TableOption {
	if opts, ok := p.From.(*PartitionOptions); ok && opts != nil {
		return opts.Entries
	}
	return nil
}

// AppendTableOption appends an attribute to a MySQL/MariaDB partition.
func (p *PartitionDefinition) AppendTableOption(option TableOption) {
	opts, ok := p.From.(*PartitionOptions)
	if !ok {
		opts = &PartitionOptions{}
		p.From = opts
	}
	opts.Entries = append(opts.Entries, option)
}

// MySQLReplaceStatement adds the optional MySQL/MariaDB clauses to their
// shared REPLACE statement without growing the common pooled node.
type MySQLReplaceStatement struct {
	*ReplaceStatement
	Modifier                 string // LOW_PRIORITY or DELAYED
	Partitions               []*Identifier
	SetColons                []bool
	SingularValue, ValuesRow bool
}

func (r *MySQLReplaceStatement) statementNode()      {}
func (r MySQLReplaceStatement) TokenLiteral() string { return "REPLACE" }

func (r *MySQLReplaceStatement) Children() []Node {
	nodes := make([]Node, 0, 1+len(r.Partitions))
	if r.ReplaceStatement != nil {
		nodes = append(nodes, r.ReplaceStatement)
	}
	for _, part := range r.Partitions {
		if part != nil {
			nodes = append(nodes, part)
		}
	}
	return nodes
}

func (r *MySQLReplaceStatement) SQL() string {
	buf := getBuf()
	defer putBuf(buf)
	r.writeSQL(buf)
	return buf.String()
}

func (r *MySQLReplaceStatement) writeSQL(buf *bytes.Buffer) {
	if r != nil && r.ReplaceStatement != nil {
		r.ReplaceStatement.writeReplaceSQL(buf, r)
	}
}
