// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// A USING key replaces exactly one column on each side of the join.
// Retain source indices, not pointers into the growing sources slice.
// Later joins can introduce a second, unrelated column of the same name.
type mergedKey struct {
	through int
	binding int // -1 for a FULL JOIN, which coalesces both inputs
}

func unsupportedUsingChain(s *ast.SelectStatement) bool {
	mixed, using := len(s.From) > 1, false
	for i := range s.Joins {
		j := &s.Joins[i]
		mixed = mixed || j.Comma || (j.Right.Modifiers != nil && j.Right.Modifiers.Group != nil)
		using = using || len(j.Using) != 0
	}
	return mixed && using
}

// localMatches searches a prefix of the current block, never a parent.
// An unknown input could supply this column, so avoid a cascade of errors.
func (s *queryScope) localMatches(name string, end int) (int, []string, bool) {
	var names []string
	start, binding := 0, 0
	if m, ok := s.merged[strings.ToLower(name)]; ok {
		start, binding = m.through+1, m.binding
		if binding < 0 {
			names = append(names, "USING ("+name+")")
		} else {
			names = append(names, s.sources[binding].name)
		}
	}
	for i := start; i < end; i++ {
		src := &s.sources[i]
		if src.table == nil {
			return 0, nil, false
		}
		if _, ok := src.table.GetColumn(name); ok {
			binding = i
			names = append(names, src.name)
		}
	}
	return binding, names, true
}

func (c *scopeCheck) bindUsing(s *queryScope, j *ast.JoinClause) bool {
	right := len(s.sources) - 1
	if right < 1 || j.Condition != nil || j.Strictness != "" {
		c.incomplete("unsupported USING join")
		return false
	}
	if s.sources[right].table == nil {
		return false // bind already reported the unresolved source
	}
	if s.merged == nil {
		s.merged = make(map[string]mergedKey)
	}
	for _, e := range j.Using {
		id, ok := e.(*ast.Identifier)
		if !ok || id == nil || id.Table != "" || id.Name == "" {
			c.incomplete("unsupported USING key")
			return false
		}
		name := strings.ToLower(id.Name)
		invalid := func(reason string) bool {
			c.errs = append(c.errs, ValidationError{Severity: "error", Line: id.Pos.Line, Column: id.Pos.Column,
				Message: fmt.Sprintf("USING column %q %s", id.Name, reason)})
			return false
		}
		if prev, exists := s.merged[name]; exists && prev.through == right {
			return invalid("appears more than once")
		}
		left, names, known := s.localMatches(id.Name, right)
		if !known {
			return false
		}
		if len(names) == 0 {
			return invalid("does not exist in the left input")
		}
		if len(names) > 1 {
			return invalid("is ambiguous in the left input")
		}
		if _, found := s.sources[right].table.GetColumn(id.Name); !found {
			return invalid("does not exist in the right input")
		}
		// INNER and LEFT expose the left key. RIGHT exposes the right key.
		// A FULL join's coalesced key is distinct from both qualified keys.
		switch j.Type {
		case "INNER", "LEFT":
		case "RIGHT":
			left = right
		case "FULL":
			left = -1
		default:
			c.incomplete("unsupported USING join")
			return false
		}
		s.merged[name] = mergedKey{through: right, binding: left}
	}
	return true
}
