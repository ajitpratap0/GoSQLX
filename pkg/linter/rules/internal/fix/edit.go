// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package fix applies edits at findings confirmed against the current SQL.
package fix

import (
	"cmp"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TokenIndex returns the token starting at pos, or -1.
func TokenIndex(tokens []models.TokenWithSpan, pos models.Location) int {
	i, ok := slices.BinarySearchFunc(tokens, pos, func(t models.TokenWithSpan, p models.Location) int {
		if t.Start.Line != p.Line {
			return cmp.Compare(t.Start.Line, p.Line)
		}
		return cmp.Compare(t.Start.Column, p.Column)
	})
	if !ok {
		return -1
	}
	return i
}

type change struct {
	start, end int
	text       string
}

// Edits uses original byte offsets even when earlier replacements change length.
type Edits struct {
	wanted map[models.Location]bool
	Offsets
	changes []change
}

func (e *Edits) Wants(pos models.Location) bool {
	return e != nil && e.wanted[pos]
}

// Offsets maps one-based byte columns to source offsets.
type Offsets []int

func LineOffsets(ctx *linter.Context) Offsets {
	starts := make(Offsets, len(ctx.Lines))
	for i := 1; i < len(starts); i++ {
		starts[i] = starts[i-1] + len(ctx.Lines[i-1]) + 1
	}
	return starts
}

func (o Offsets) Offset(pos models.Location) int {
	if pos.Line < 1 || pos.Line > len(o) || pos.Column < 1 {
		return -1
	}
	return o[pos.Line-1] + pos.Column - 1
}

func (e *Edits) Replace(start, end int, text string) {
	e.changes = append(e.changes, change{start, end, text})
}

// Run the same scan under LintString so dialect, tokens and AST match Check.
type rescan struct {
	linter.Rule
	edits Edits
	scan  func(*linter.Context, *Edits) []linter.Violation
}

func (r *rescan) Check(ctx *linter.Context) ([]linter.Violation, error) {
	if ctx.Tokens != nil {
		r.edits.Offsets = LineOffsets(ctx)
		r.scan(ctx, &r.edits)
	}
	return nil, nil
}

func Apply(rule linter.Rule, dialect keywords.SQLDialect, host models.HostSyntax, sql string, vs []linter.Violation, scan func(*linter.Context, *Edits) []linter.Violation) (string, error) {
	r := &rescan{Rule: rule, scan: scan}
	e := &r.edits
	e.wanted = make(map[models.Location]bool, len(vs))
	for _, v := range vs {
		if v.CanAutoFix && v.Rule == rule.ID() {
			e.wanted[v.Location] = true
		}
	}
	if len(e.wanted) == 0 {
		return sql, nil
	}
	l := linter.New(r)
	l.SetDialect(dialect)
	l.SetHostSyntax(host)
	if res := l.LintString(sql, ""); res.Error != nil || len(e.changes) == 0 {
		return sql, res.Error
	}
	slices.SortFunc(e.changes, func(a, b change) int { return cmp.Compare(a.start, b.start) })
	var out strings.Builder
	out.Grow(len(sql))
	last := 0
	for _, c := range e.changes {
		if c.start < last || c.start > c.end || c.end > len(sql) {
			return sql, nil
		}
		out.WriteString(sql[last:c.start])
		out.WriteString(c.text)
		last = c.end
	}
	out.WriteString(sql[last:])
	return out.String(), nil
}
