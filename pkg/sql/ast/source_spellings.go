// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

// ClearSourceSpellings switches every recorded source spelling in the tree
// under n to the canonical form the renderers wrote before they kept the
// source's: CAST(x AS t) for x::t, LIMIT n OFFSET m, AS before aliases as
// the renderer chooses, DISTINCT, AND, IS [NOT] NULL, a ';' after every
// T-SQL body statement, columns before table constraints, ON DELETE before
// ON UPDATE, merged adjacent string literals, and so on. Stored legacy
// fingerprints are computed from the rendered tree and must not change, so
// their normalizer calls it before rendering; the formatter calls it on its
// copy of a tree it renders for another dialect.
func ClearSourceSpellings(n Node) {
	if n == nil {
		return
	}
	Inspect(n, func(n Node) bool {
		sourceSpelling(n, true)
		return true
	})
}

// HasSourceSpelling reports whether node n itself (not its children) holds a
// source spelling that ClearSourceSpellings switches to the canonical form.
// It does not allocate.
func HasSourceSpelling(n Node) bool {
	return sourceSpelling(n, false)
}

// sourceSpelling reports whether node n itself holds a source spelling and,
// with clear set, switches it to the canonical form.
func sourceSpelling(n Node, clear bool) bool {
	found := false
	set := func(b *bool) {
		if *b {
			found = true
			if clear {
				*b = false
			}
		}
	}
	switch x := n.(type) {
	case *AST:
		if x.HasUnterminated() {
			found = true
			if clear {
				x.ClearUnterminated()
			}
		}
	case *CastExpression:
		if x != nil {
			set(&x.DoubleColon)
		}
	case *SelectStatement:
		if x == nil {
			return false
		}
		if e := x.Extras; e != nil {
			set(&e.LimitComma)
			set(&e.OffsetFirst)
			if e.DistinctWord != DistinctPlain {
				found = true
				if clear {
					e.DistinctWord = DistinctPlain
				}
			}
			if e.LimitBy != nil {
				set(&e.LimitBy.Comma)
			}
			if e.Parens != 0 || e.OuterParens != 0 || e.WithBeforeParens {
				found = true
				if clear {
					e.Parens, e.OuterParens, e.WithBeforeParens = 0, 0, false
				}
			}
		}
		if x.ConnectBy != nil {
			set(&x.ConnectBy.StartWithAfter)
		}
		for i := range x.From {
			found = tableReferenceSpelling(&x.From[i], clear) || found
		}
		found = joinsSpelling(x.Joins, clear) || found
	case *SetOperation:
		if x != nil && (x.Parens != 0 || x.OuterParens != 0 || x.WithBeforeParens) {
			found = true
			if clear {
				x.Parens, x.OuterParens, x.WithBeforeParens = 0, 0, false
			}
		}
	case *QueryTail:
		if x != nil {
			set(&x.LimitComma)
			set(&x.OffsetFirst)
		}
	case *AliasedExpression:
		if x != nil {
			if x.AliasLiteral != nil {
				found = true
				if clear {
					x.AliasLiteral = nil
				}
			}
			set(&x.AliasBare)
		}
	case *TableReference:
		found = tableReferenceSpelling(x, clear)
	case *JoinClause:
		if x != nil {
			found = joinSpelling(x, clear)
		}
	case *BinaryExpression:
		if x != nil {
			set(&x.AmpAnd)
			set(&x.PostfixNull)
			set(&x.NotInline)
		}
	case *VariantPath:
		if x != nil {
			for i := range x.Segments {
				set(&x.Segments[i].Colon)
				set(&x.Segments[i].Bare)
			}
		}
	case *NamedArgument:
		if x != nil {
			set(&x.Bare)
			set(&x.ColonEquals)
		}
	case *LiteralValue:
		if x != nil && x.extras != nil && x.extras.Pieces != nil {
			found = true
			if clear {
				// Copy on write: a tree copied for rendering shares the
				// unexported extras with the tree it was copied from.
				e := *x.extras
				e.Pieces = nil
				x.extras = &e
			}
		}
	case *TypedLiteral:
		if x != nil {
			set(&x.RawBackslash)
		}
	case *DeleteStatement:
		if x != nil {
			set(&x.NoFrom)
		}
	case *InsertStatement:
		if x != nil {
			set(&x.EmptyColumnList)
		}
	case *ReplaceStatement:
		if x != nil {
			set(&x.NoInto)
			set(&x.EmptyColumnList)
			if x.TableNameQuote != 0 {
				found = true
				if clear {
					x.TableNameQuote = 0
				}
			}
		}
	case *MergeStatement:
		if x != nil {
			set(&x.TargetAliasAS)
			set(&x.SourceAliasAS)
			found = tableReferenceSpelling(&x.TargetTable, clear) || found
		}
	case *CreateTableStatement:
		if x == nil {
			return false
		}
		for i := range x.Columns {
			found = columnConstraintsSpelling(x.Columns[i].Constraints, clear) || found
		}
		for i := range x.Constraints {
			found = tableConstraintSpelling(&x.Constraints[i], clear) || found
		}
		found = partitionsSpelling(x.Partitions, clear) || found
	case *AlterTableOperation:
		if x != nil {
			found = partitionsSpelling(x.PartitionDefinitions, clear)
		}
	case *CreateIndexStatement:
		if x != nil {
			found = partitionsSpelling(x.PartitionDefs, clear)
		}
	case *ColumnDef:
		if x != nil {
			found = columnConstraintsSpelling(x.Constraints, clear)
		}
	case *TableConstraint:
		found = tableConstraintSpelling(x, clear)
	case *ColumnConstraint:
		if x != nil {
			found = columnConstraintSpelling(x, clear)
		}
	case *CreateSequenceStatement:
		if x != nil && x.Options.Forms != 0 {
			found = true
			if clear {
				x.Options.Forms = 0
			}
		}
	case *AlterSequenceStatement:
		if x != nil && x.Options.Forms != 0 {
			found = true
			if clear {
				x.Options.Forms = 0
			}
		}
	case *BlockStatement:
		if x != nil && x.Unterminated.Any() {
			found = true
			if clear {
				x.Unterminated = StatementMarks{}
			}
		}
	case *TryCatchStatement:
		if x != nil && (x.TryUnterminated.Any() || x.CatchUnterminated.Any()) {
			found = true
			if clear {
				x.TryUnterminated, x.CatchUnterminated = StatementMarks{}, StatementMarks{}
			}
		}
	case *CreateTriggerStatement:
		if x != nil && x.BodyUnterminated.Any() {
			found = true
			if clear {
				x.BodyUnterminated = StatementMarks{}
			}
		}
	}
	return found
}

func tableReferenceSpelling(t *TableReference, clear bool) bool {
	if t == nil {
		return false
	}
	found := t.AliasAS
	if m := t.Modifiers; m != nil {
		found = found || m.ValuesBare || m.HintsNoWith
		if clear {
			m.ValuesBare, m.HintsNoWith = false, false
		}
	}
	if clear {
		t.AliasAS = false
	}
	return found
}

func joinsSpelling(joins []JoinClause, clear bool) bool {
	found := false
	for i := range joins {
		found = joinSpelling(&joins[i], clear) || found
	}
	return found
}

func joinSpelling(j *JoinClause, clear bool) bool {
	found := j.CloseParens != 0 || j.StrictnessAfter
	if found && clear {
		j.CloseParens, j.StrictnessAfter = 0, false
	}
	found = tableReferenceSpelling(&j.Left, clear) || found
	return tableReferenceSpelling(&j.Right, clear) || found
}

func columnConstraintsSpelling(cs []ColumnConstraint, clear bool) bool {
	found := false
	for i := range cs {
		found = columnConstraintSpelling(&cs[i], clear) || found
	}
	return found
}

func columnConstraintSpelling(c *ColumnConstraint, clear bool) bool {
	found := c.ExprBare || c.References != nil && c.References.UpdateFirst
	if found && clear {
		c.ExprBare = false
		if c.References != nil {
			c.References.UpdateFirst = false
		}
	}
	return found
}

func tableConstraintSpelling(c *TableConstraint, clear bool) bool {
	if c == nil {
		return false
	}
	found := c.CheckBare || c.BeforeColumn != 0 || c.References != nil && c.References.UpdateFirst
	if !clear || !found {
		return found
	}
	if c.CheckBare {
		// The bare ClickHouse CHECK kept its own parentheses in Check.
		if p, ok := c.Check.(*ParenthesizedExpression); ok && p.Expr != nil {
			c.Check = p.Expr
		}
	}
	c.CheckBare, c.BeforeColumn = false, 0
	if c.References != nil {
		c.References.UpdateFirst = false
	}
	return found
}

func partitionsSpelling(defs []PartitionDefinition, clear bool) bool {
	found := false
	for i := range defs {
		if defs[i].LessThanBare {
			found = true
			if clear {
				defs[i].LessThanBare = false
			}
		}
		found = partitionsSpelling(defs[i].SubPartitions, clear) || found
	}
	return found
}
