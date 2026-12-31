// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package jinja

import (
	"errors"
	"strconv"
	"strings"

	sqlerr "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

type mask struct {
	span          // offsets in the masked SQL
	prefix, value string
}

// Mask returns the current SQL, including any changes selected by Resolve.
func (t *Template) Mask() string { return t.sql }

// fill writes across line breaks without moving them. Short constructs can
// grow if even the delimiters and index won't fit.
func fill(s, id string, pad byte) string {
	b := make([]byte, len(s))
	n := 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\r' || s[i] == '\n':
			b[i] = s[i]
		case n < len(id):
			b[i] = id[n]
			n++
		default:
			b[i] = pad
		}
	}
	return string(b) + id[n:]
}

func (t *Template) build() {
	var b strings.Builder
	b.Grow(len(t.src))
	t.masks = make([]mask, len(t.parts))
	width := len(strconv.Itoa(len(t.parts) - 1))
	cursor := 0
	for i, p := range t.parts {
		b.WriteString(t.src[cursor:p.start])
		cursor = p.end
		s := t.src[p.start:p.end]
		index := strconv.Itoa(i)
		id := t.marker + strings.Repeat("0", width-len(index)) + index
		if p.quoted && p.role != comment {
			id = "-" + id
		}
		m := mask{span: span{start: b.Len()}}
		switch p.role {
		case comment:
			m.value = "/*" + fill(s[2:len(s)-2], id, '*') + "*/"
		case text:
			m.value = fill(s, id, '_')
		default:
			if n := strings.LastIndexAny(s, "\r\n"); n >= 0 {
				m.prefix = "/*" + fill(s[2:n+1], "", '*') + "*/"
				s = s[min(len(s), n+3):]
			}
			if p.role == query {
				m.prefix += "SELECT "
				s = s[min(len(s), 7):]
			}
			m.value = fill(s, id, '_')
		}
		b.WriteString(m.prefix)
		b.WriteString(m.value)
		m.end = b.Len()
		t.masks[i] = m
	}
	b.WriteString(t.src[cursor:])
	t.sql = b.String()
}

func offset(s string, loc models.Location) int {
	if loc.Line < 1 || loc.Column < 1 {
		return -1
	}
	pos := len(s) - len(strings.TrimPrefix(s, "\ufeff"))
	for line := 1; line < loc.Line; line++ {
		n := strings.IndexByte(s[pos:], '\n')
		if n < 0 {
			return len(s)
		}
		pos += n + 1
	}
	return pos + min(len(s)-pos, loc.Column-1)
}

// Compare progress in source coordinates, so growing a short stand-in
// doesn't count as advancing the parse.
func (t *Template) position(err error) int {
	var e *sqlerr.Error
	if !errors.As(err, &e) {
		return -1
	}
	pos := offset(t.sql, e.Location)
	delta := 0
	for i, m := range t.masks {
		if m.start > pos {
			break
		}
		p := t.parts[i]
		if pos < m.end {
			return p.start
		}
		delta = m.end - p.end
	}
	return pos - delta
}

func (t *Template) candidate(pos int) int {
	for i := len(t.parts) - 1; i >= 0; i-- {
		p := t.parts[i]
		if p.start > pos {
			continue
		}
		// The error can follow the parentheses around it: FROM ({{ x }}) AS a.
		if p.end < pos && strings.Trim(t.src[p.end:pos], ") \t\r\n") != "" {
			break
		}
		if p.expr {
			return i
		}
		pos = p.start
	}
	return -1
}

// collapse hides the innermost enclosing conditional or loop. A parser
// often points at the first token AFTER the block (e.g. a dangling comma).
func (t *Template) collapse(pos int) bool {
	for _, block := range t.blocks {
		if pos < block.start || pos > block.end && strings.TrimSpace(t.src[block.end:pos]) != "" {
			continue
		}
		for i, p := range t.parts {
			if p.start != block.start || p.end >= block.end {
				continue
			}
			j := i + 1
			for j < len(t.parts) && t.parts[j].end <= block.end {
				j++
			}
			t.parts[i] = part{span: block}
			t.parts = append(t.parts[:i+1], t.parts[j:]...)
			return true
		}
	}
	return false
}

// maxTries bounds the calls that Resolve makes, the last of which reports
// the error.
const maxTries = 64

// Resolve tries the SQL consumer first with the default roles. A successful
// call is always the last one, so consumers can keep its result. On failure
// the last call is the one whose error is reported: that of the roles that
// read the furthest, without a block hidden, since an error can be in it.
func (t *Template) Resolve(try func(string) error) error {
	err := t.resolve(try)
	if err == nil || !escapedQuote(t.src) {
		return err
	}
	if other, e := scanTemplate(t.src, !t.plain); e == nil && other.resolve(try) == nil {
		*t = *other
		return nil
	}
	return try(t.sql)
}

func (t *Template) resolve(try func(string) error) error {
	first := try(t.sql)
	if first == nil || len(t.parts) == 0 {
		return first
	}
	t.parts = append([]part(nil), t.parts...)
	pos := t.position(first)
	tries := 1
	var shown []part // the roles before the first hidden block
	for pos >= 0 && tries < maxTries-1 {
		if i := t.candidate(pos); i >= 0 {
			old := t.parts[i].role
			best, furthest := old, pos
			for _, r := range []role{query, comment, name} {
				if r == old || tries >= maxTries-1 {
					continue
				}
				t.parts[i].role = r
				t.build()
				tries++
				err := try(t.sql)
				if err == nil {
					return nil
				}
				if next := t.position(err); next > furthest {
					best, furthest = r, next
				}
			}
			t.parts[i].role = best
			if best != old {
				pos = furthest
				continue
			}
		}
		if tries >= maxTries-1 {
			break
		}
		if shown == nil {
			shown = append([]part(nil), t.parts...)
		}
		if !t.collapse(pos) {
			break
		}
		t.build()
		tries++
		err := try(t.sql)
		if err == nil {
			return nil
		}
		pos = t.position(err)
	}
	if tries == 1 {
		return first
	}
	if shown != nil {
		t.parts = shown
	}
	t.build()
	return try(t.sql)
}
