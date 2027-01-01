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
	"slices"
	"strings"
)

// StarExpression is a select-list wildcard with column modifiers:
//
//	SELECT * EXCLUDE (a, b) FROM t                 -- Snowflake, DuckDB
//	SELECT * EXCEPT (a) FROM t                     -- ClickHouse, BigQuery
//	SELECT * REPLACE (UPPER(name) AS name) FROM t  -- Snowflake, ClickHouse, BigQuery
//	SELECT t.* RENAME (id AS t_id) FROM t          -- Snowflake
//	SELECT * ILIKE '%name%' FROM t                 -- Snowflake
//
// A plain "*" or "t.*" without modifiers stays an *Identifier with Name "*";
// StarExpression is only produced when at least one modifier is present.
type StarExpression struct {
	// Star is the wildcard itself: an *Identifier with Name "*" and an
	// optional Table qualifier. ClickHouse also allows the result of earlier
	// modifiers here, preserving the order of repeated or interleaved stages.
	Star Expression
	// Ilike is the Snowflake / ClickHouse ILIKE pattern (a string literal),
	// or nil. With Like set it is a ClickHouse LIKE pattern instead, matched
	// case-sensitively.
	Ilike Expression
	// ExcludeKeyword is EXCLUDE or EXCEPT; Exclude lists the excluded columns.
	ExcludeKeyword string
	Exclude        []string
	excludeDots    []NameDots
	// ExcludeStrict is the ClickHouse EXCEPT STRICT, which fails when an
	// excluded column does not exist.
	ExcludeStrict bool
	Like          bool
	// ExceptPattern is the ClickHouse EXCEPT ('regexp') pattern (a string
	// literal): the columns whose names match are left out. nil when absent.
	ExceptPattern Expression
	// Replace holds REPLACE (expr AS col, ...) items; ReplaceStrict is the
	// ClickHouse REPLACE STRICT.
	Replace       []*AliasedExpression
	ReplaceStrict bool
	// ReplaceQualifiers[i] contains the name parts before Replace[i].Alias
	// in DuckDB REPLACE (expr AS t.col). Trailing empty entries are omitted.
	ReplaceQualifiers [][]string
	// Rename holds RENAME (col AS new_name, ...) items.
	Rename []StarRename
	// Apply holds the ClickHouse APPLY (function) transformers, in order. The
	// wildcard may also be a COLUMNS('regexp') call.
	Apply []Expression
	// ApplyBare marks, bit i for Apply[i], a transformer written without
	// parentheses (APPLY toString), which renderers write back that way;
	// ClearSourceSpellings writes APPLY (f). Only the first 64 are marked.
	ApplyBare uint64
	// Delimiter marks for EXCEPT or EXCLUDE names. Nil for ordinary names.
	ExcludeMarks *StarExcludeMarks
}

// MergeExclude folds a wildcard with an EXCEPT list that s only adds another
// EXCEPT list to into s: * EXCEPT (x) EXCEPT (y) is * EXCEPT (x, y). It reports
// false, and changes nothing, when either has another modifier.
func (s *StarExpression) MergeExclude() bool {
	only := func(x *StarExpression) bool {
		return len(x.Exclude) > 0 && !x.ExcludeStrict && x.Ilike == nil && x.ExceptPattern == nil && len(x.Replace) == 0 &&
			len(x.Rename) == 0 && len(x.Apply) == 0 && x.excludeDots == nil && x.ExcludeMarks == nil
	}
	inner, ok := s.Star.(*StarExpression)
	if !ok || !only(s) || !only(inner) {
		return false
	}
	if _, nested := inner.Star.(*StarExpression); nested && !inner.MergeExclude() {
		return false
	}
	names := inner.Exclude
	for _, name := range s.Exclude {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	s.Star, s.Exclude = inner.Star, names
	return true
}

// StarExcludeMarks keeps delimiter information only for lists needing it.
type StarExcludeMarks struct {
	Quotes []NameQuote
	Dots   []NameDots
}

// ExcludeNameMarks returns the delimiter marks of the i-th EXCEPT / EXCLUDE name.
func (s *StarExpression) ExcludeNameMarks(i int) (NameQuote, NameDots) {
	if m := s.ExcludeMarks; m != nil && i >= 0 {
		return nameQuoteAt(m.Quotes, i), dotsAt(m.Dots, i)
	}
	return 0, 0
}

// applyBareAt reports whether Apply[i] was written without parentheses (a
// bare function name, marked in ApplyBare).
func (s *StarExpression) applyBareAt(i int) bool {
	return i < 64 && s.ApplyBare&(1<<uint(i)) != 0
}

// StarRename is one RENAME (old AS new) item of a StarExpression.
type StarRename struct {
	Column     string
	ColumnDots NameDots // dots inside delimited parts of Column
	Alias      string
}

func (s *StarExpression) expressionNode()     {}
func (s StarExpression) TokenLiteral() string { return "*" }

// Children returns the wildcard, the ILIKE pattern and the REPLACE items.
func (s StarExpression) Children() []Node {
	nodes := make([]Node, 0, 2+len(s.Replace))
	if s.Star != nil {
		nodes = append(nodes, s.Star)
	}
	if s.Ilike != nil {
		nodes = append(nodes, s.Ilike)
	}
	if s.ExceptPattern != nil {
		nodes = append(nodes, s.ExceptPattern)
	}
	for _, r := range s.Replace {
		if r != nil {
			nodes = append(nodes, r)
		}
	}
	for _, a := range s.Apply {
		if a != nil {
			nodes = append(nodes, a)
		}
	}
	return nodes
}

// SQL renders the wildcard and its modifiers.
func (s *StarExpression) SQL() string {
	if s == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	s.writeSQL(buf)
	return buf.String()
}

func (s *StarExpression) writeSQL(buf *bytes.Buffer) {
	if s == nil {
		return
	}
	if s.Star != nil {
		writeExpr(buf, s.Star)
	} else {
		buf.WriteByte('*')
	}
	if s.Ilike != nil {
		if s.Like {
			buf.WriteString(" LIKE ")
		} else {
			buf.WriteString(" ILIKE ")
		}
		writeExpr(buf, s.Ilike)
	}
	if s.ExceptPattern != nil {
		buf.WriteString(" EXCEPT ")
		if s.ExcludeStrict && len(s.Exclude) == 0 {
			buf.WriteString("STRICT ")
		}
		buf.WriteByte('(')
		writeExpr(buf, s.ExceptPattern)
		buf.WriteByte(')')
	}
	if len(s.Exclude) > 0 {
		kw := "EXCLUDE"
		if strings.EqualFold(s.ExcludeKeyword, "EXCEPT") {
			kw = "EXCEPT"
		}
		buf.WriteByte(' ')
		buf.WriteString(kw)
		if s.ExcludeStrict && kw == "EXCEPT" {
			buf.WriteString(" STRICT")
		}
		buf.WriteString(" (")
		for i, n := range s.Exclude {
			if i > 0 {
				buf.WriteString(", ")
			}
			s.writeExcludeName(buf, n, i)
		}
		buf.WriteByte(')')
	}
	if len(s.Replace) > 0 {
		buf.WriteString(" REPLACE ")
		if s.ReplaceStrict {
			buf.WriteString("STRICT ")
		}
		buf.WriteByte('(')
		for i, r := range s.Replace {
			if i > 0 {
				buf.WriteString(", ")
			}
			if r == nil {
				continue
			}
			writeExpr(buf, r.Expr)
			buf.WriteString(" AS ")
			s.writeReplaceName(buf, i)
		}
		buf.WriteByte(')')
	}
	for i, a := range s.Apply {
		if s.applyBareAt(i) {
			buf.WriteString(" APPLY ")
			writeExpr(buf, a)
			continue
		}
		buf.WriteString(" APPLY (")
		writeExpr(buf, a)
		buf.WriteByte(')')
	}
	if len(s.Rename) > 0 {
		buf.WriteString(" RENAME (")
		for i, r := range s.Rename {
			if i > 0 {
				buf.WriteString(", ")
			}
			writeStarColumnName(buf, r.Column, r.ColumnDots)
			buf.WriteString(" AS ")
			writeName(buf, r.Alias)
		}
		buf.WriteByte(')')
	}
}

// AddExclude keeps the joined spelling available to callers while recording
// which dots belong to a delimited column name.
func (s *StarExpression) AddExclude(name string, dots NameDots) {
	setDotsAt(&s.excludeDots, len(s.Exclude), dots)
	s.Exclude = append(s.Exclude, name)
}

// ReplaceNameSQL renders the qualified target of a REPLACE item.
func (s *StarExpression) ReplaceNameSQL(i int) string {
	buf := getBuf()
	defer putBuf(buf)
	s.writeReplaceName(buf, i)
	return buf.String()
}

func (s *StarExpression) writeReplaceName(buf *bytes.Buffer, i int) {
	if i < len(s.ReplaceQualifiers) {
		for _, part := range s.ReplaceQualifiers[i] {
			writeName(buf, part)
			buf.WriteByte('.')
		}
	}
	writeNameQ(buf, s.Replace[i].Alias, s.Replace[i].AliasQuote)
}

// ExcludeSQL renders one EXCLUDE or EXCEPT name.
func (s *StarExpression) ExcludeSQL(i int) string {
	buf := getBuf()
	defer putBuf(buf)
	s.writeExcludeName(buf, s.Exclude[i], i)
	return buf.String()
}

func (s *StarExpression) writeExcludeName(buf *bytes.Buffer, name string, i int) {
	if q, d := s.ExcludeNameMarks(i); q != 0 && !strings.HasPrefix(name, "@") { // "@a/b" is no stage here
		writeQualifiedNameDots(buf, name, q, d)
		return
	}
	writeStarColumnName(buf, name, dotsAt(s.excludeDots, i))
}

// ColumnSQL renders the source name of a RENAME item.
func (r StarRename) ColumnSQL() string {
	return starColumnSQL(r.Column, r.ColumnDots)
}

func starColumnSQL(name string, d NameDots) string {
	if d == 0 && !strings.Contains(name, ".") {
		return QuoteName(name)
	}
	buf := getBuf()
	defer putBuf(buf)
	writeStarColumnName(buf, name, d)
	return buf.String()
}

func writeStarColumnName(buf *bytes.Buffer, name string, d NameDots) {
	for dots := strings.Count(name, "."); ; {
		part, rest, left, more := d.cutPart(name, dots, 0)
		writeName(buf, part)
		if !more {
			return
		}
		buf.WriteByte('.')
		name, dots = rest, left
	}
}
