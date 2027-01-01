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
// with reset set, switches it to the canonical form.
func sourceSpelling(n Node, reset bool) bool {
	found := false
	set := func(b *bool) {
		if *b {
			found = true
			if reset {
				*b = false
			}
		}
	}
	switch x := n.(type) {
	case *AST:
		if x.HasUnterminated() {
			found = true
			if reset {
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
		set(&x.FromFirst)
		if e := x.Extras; e != nil {
			if d := e.DuckDB; d != nil {
				set(&d.PercentSign)
				set(&d.TableWord)
				set(&d.NoSelect) // goes with FromFirst
				found = sampleSpelling(d.Sample, reset) || found
			}
			set(&e.LimitComma)
			set(&e.OffsetFirst)
			if e.DistinctWord != DistinctPlain && e.DistinctWord != SelectAllRows {
				found = true
				if reset {
					e.DistinctWord = DistinctPlain
				}
			}
			if e.LimitBy != nil {
				set(&e.LimitBy.Comma)
			}
			if e.Parens != 0 || e.OuterParens != 0 || e.WithBeforeParens {
				found = true
				if reset {
					e.Parens, e.OuterParens, e.WithBeforeParens = 0, 0, false
				}
			}
		}
		if x.ConnectBy != nil {
			set(&x.ConnectBy.StartWithAfter)
		}
		for i := range x.From {
			found = tableReferenceSpelling(&x.From[i], reset) || found
		}
		found = joinsSpelling(x.Joins, reset) || found
	case *SetOperation:
		if x != nil && (x.Parens != 0 || x.OuterParens != 0 || x.WithBeforeParens) {
			found = true
			if reset {
				x.Parens, x.OuterParens, x.WithBeforeParens = 0, 0, false
			}
		}
	case *PipeQuery:
		if x != nil && x.Parens != 0 && len(x.Operators) == 0 && x.Query != nil {
			found = true
			if reset {
				x.Parens = 0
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
				if reset {
					x.AliasLiteral = nil
				}
			}
			set(&x.AliasBare)
			set(&x.AliasFirst)
		}
	case *FunctionCall:
		if x != nil && x.Extras != nil {
			set(&x.Extras.FilterBare)
		}
	case *TableSampleClause:
		found = sampleSpelling(x, reset)
	case *StarExpression:
		if x != nil && x.ApplyBare != 0 {
			found = true
			if reset {
				x.ApplyBare = 0
			}
		}
	case *TableReference:
		found = tableReferenceSpelling(x, reset)
	case *JoinClause:
		if x != nil {
			found = joinSpelling(x, reset)
		}
	case *BinaryExpression:
		if x != nil {
			set(&x.AmpAnd)
			set(&x.PostfixNull)
			if x.NotInline && (x.Extras == nil || x.Extras.Escape == nil) {
				set(&x.NotInline)
			}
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
		if x != nil && x.extras != nil {
			e := x.extras
			pieces := e.Pieces != nil && e.Pieces.BigQueryPrefixes == nil && e.Prefix != "N" && len(e.Pieces.DoubleQuoted) == 0
			if pieces || e.BytesFirst {
				found = true
				if reset {
					// The copy shares the literal's unexported extras.
					extras := *e
					if pieces {
						extras.Pieces = nil
					}
					extras.BytesFirst = false
					x.extras = &extras
				}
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
			// Dots inside a part need the marks even in canonical SQL.
			// Stable fingerprint trees carry neither kind of dot mark.
			if x.TableNameQuote != 0 && x.tableNameDots == 0 && !x.TableNameQuote.WholeFor(x.TableName) {
				found = true
				if reset {
					x.TableNameQuote = 0
				}
			}
		}
	case *MergeStatement:
		if x != nil {
			set(&x.TargetAliasAS)
			set(&x.SourceAliasAS)
			found = tableReferenceSpelling(&x.TargetTable, reset) || found
		}
	case *CreateTableStatement:
		if x == nil {
			return false
		}
		for i := range x.Columns {
			found = columnConstraintsSpelling(x.Columns[i].Constraints, reset) || found
		}
		for i := range x.Constraints {
			found = tableConstraintSpelling(&x.Constraints[i], reset) || found
		}
		found = partitionsSpelling(x.Partitions, reset) || found
	case *AlterTableOperation:
		if x != nil {
			found = partitionsSpelling(x.PartitionDefinitions, reset)
		}
	case *CreateIndexStatement:
		if x != nil {
			found = partitionsSpelling(x.PartitionDefs, reset)
		}
	case *ColumnDef:
		if x != nil {
			found = columnConstraintsSpelling(x.Constraints, reset)
		}
	case *TableConstraint:
		found = tableConstraintSpelling(x, reset)
	case *ColumnConstraint:
		if x != nil {
			found = columnConstraintSpelling(x, reset)
		}
	case *CreateSequenceStatement:
		if x != nil && x.Options.Forms != 0 {
			found = true
			if reset {
				x.Options.Forms = 0
			}
		}
	case *AlterSequenceStatement:
		if x != nil && x.Options.Forms != 0 {
			found = true
			if reset {
				x.Options.Forms = 0
			}
		}
	case *BlockStatement:
		if x != nil && x.Unterminated.Any() {
			found = true
			if reset {
				x.Unterminated = StatementMarks{}
			}
		}
	case *TryCatchStatement:
		if x != nil && (x.TryUnterminated.Any() || x.CatchUnterminated.Any()) {
			found = true
			if reset {
				x.TryUnterminated, x.CatchUnterminated = StatementMarks{}, StatementMarks{}
			}
		}
	case *CreateRoutineStatement:
		if x != nil && x.BodyUnterminated.Any() {
			found = true
			if reset {
				x.BodyUnterminated = StatementMarks{}
			}
		}
	case *CreateTriggerStatement:
		if x != nil && x.BodyUnterminated.Any() {
			found = true
			if reset {
				x.BodyUnterminated = StatementMarks{}
			}
		}
	}
	return found
}

func sampleSpelling(s *TableSampleClause, reset bool) bool {
	if s == nil || !s.SizeFirst && !s.PercentSign {
		return false
	}
	if reset {
		s.SizeFirst, s.PercentSign = false, false
	}
	return true
}

func tableReferenceSpelling(t *TableReference, reset bool) bool {
	if t == nil {
		return false
	}
	// An explicit AS on JSON_TABLE is part of the row source spelling
	// we retain when preparing a tree for the formatter.
	keepAS := t.AliasAS && (t.TableFunc != nil && t.TableFunc.hasJSONTable() ||
		t.Modifiers != nil && t.Modifiers.WithOffset != nil && t.Modifiers.WithOffset.AliasQuote.BareHash() ||
		len(t.Alias) != 0 && t.Alias[0] >= '0' && t.Alias[0] <= '9')
	found := t.AliasAS && !keepAS
	if st := t.ForSystemTime; st != nil && st.AfterAlias {
		found = true
		if reset {
			st.AfterAlias = false
		}
	}
	if m := t.Modifiers; m != nil {
		found = found || m.ValuesBare || m.HintsNoWith
		if reset {
			m.ValuesBare, m.HintsNoWith = false, false
		}
	}
	if reset && !keepAS {
		t.AliasAS = false
	}
	return found
}

func joinsSpelling(joins []JoinClause, reset bool) bool {
	found := false
	for i := range joins {
		found = joinSpelling(&joins[i], reset) || found
	}
	return found
}

func joinSpelling(j *JoinClause, reset bool) bool {
	found := j.CloseParens != 0 || j.StrictnessAfter || j.Outer
	if found && reset {
		j.CloseParens, j.StrictnessAfter, j.Outer = 0, false, false
	}
	found = tableReferenceSpelling(&j.Left, reset) || found
	return tableReferenceSpelling(&j.Right, reset) || found
}

func columnConstraintsSpelling(cs []ColumnConstraint, reset bool) bool {
	found := false
	for i := range cs {
		found = columnConstraintSpelling(&cs[i], reset) || found
	}
	return found
}

func columnConstraintSpelling(c *ColumnConstraint, reset bool) bool {
	found := c.ExprBare || c.References != nil && c.References.UpdateFirst
	if found && reset {
		c.ExprBare = false
		if c.References != nil {
			c.References.UpdateFirst = false
		}
	}
	return found
}

func tableConstraintSpelling(c *TableConstraint, reset bool) bool {
	if c == nil {
		return false
	}
	found := c.CheckBare || c.BeforeColumn != 0 || c.References != nil && c.References.UpdateFirst
	if !reset || !found {
		return found
	}
	// A bare ClickHouse CHECK never holds a ParenthesizedExpression (the
	// parser unwraps CHECK (expr)), so its expression is rendered as is.
	c.CheckBare, c.BeforeColumn = false, 0
	if c.References != nil {
		c.References.UpdateFirst = false
	}
	return found
}

func partitionsSpelling(defs []PartitionDefinition, reset bool) bool {
	found := false
	for i := range defs {
		if defs[i].LessThanBare {
			found = true
			if reset {
				defs[i].LessThanBare = false
			}
		}
		found = partitionsSpelling(defs[i].SubPartitions, reset) || found
	}
	return found
}
