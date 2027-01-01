// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

// RedshiftLayoutChange holds the mode and columns of an ALTER DISTSTYLE,
// ALTER DISTKEY or ALTER [COMPOUND] SORTKEY operation.
type RedshiftLayoutChange struct {
	Mode     string // AUTO, EVEN, ALL, KEY or NONE, as allowed by the action
	DistKey  *Identifier
	SortKeys []*Identifier
	Compound bool // the optional COMPOUND keyword before SORTKEY
}

func (*RedshiftLayoutChange) TokenLiteral() string { return "ALTER TABLE" }

func (c *RedshiftLayoutChange) Children() []Node {
	var nodes []Node
	if c.DistKey != nil {
		nodes = append(nodes, c.DistKey)
	}
	for _, key := range c.SortKeys {
		nodes = append(nodes, key)
	}
	return nodes
}

func (c *RedshiftLayoutChange) release(mode releaseMode) {
	if c.DistKey != nil {
		releaseExpression(c.DistKey, mode)
	}
	for _, key := range c.SortKeys {
		releaseExpression(key, mode)
	}
	*c = RedshiftLayoutChange{}
}

func (w alterWriter) writeRedshiftLayout(op *AlterTableOperation) {
	c := op.RedshiftLayout
	if c == nil {
		return
	}
	switch op.Type {
	case RedshiftAlterDistStyle:
		w.kwStr("ALTER DISTSTYLE ")
		switch c.Mode {
		case "AUTO", "EVEN", "ALL":
			w.kwStr(c.Mode)
		case "KEY":
			w.kwStr("KEY DISTKEY ")
			w.expr(c.DistKey)
		}
	case RedshiftAlterDistKey:
		w.kwStr("ALTER DISTKEY ")
		w.expr(c.DistKey)
	case RedshiftAlterSortKey:
		w.kwStr("ALTER ")
		if c.Compound {
			w.kwStr("COMPOUND ")
		}
		w.kwStr("SORTKEY ")
		switch c.Mode {
		case "AUTO", "NONE":
			w.kwStr(c.Mode)
		default:
			w.str("(")
			for i, key := range c.SortKeys {
				if i > 0 {
					w.str(", ")
				}
				w.expr(key)
			}
			w.str(")")
		}
	}
}
