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

// NameDots records which dots of a joined name are text of a delimited part
// and do not separate two parts: s."a.b" and s.a.b are both kept as "s.a.b".
// Dot 0 is the last dot of the full name (Table + "." + Name for an
// Identifier); the last MaxNameDots dots can be recorded. The zero value
// means that every dot separates two parts, which is so for all but a few
// names.
//
// It is kept beside NameQuote and not in it, so that the nodes the parser
// allocates for every query keep their size: Identifier and FunctionCall hold
// it in padding, and a TableReference in its Modifiers, which only such a
// table then needs. It counts only for a part that NameQuote marks as
// delimited, so replacing a name and clearing its marks also drops its dots.
type NameDots uint8

// MaxNameDots is the number of dots of a name, counted from its end, that a
// NameDots can record.
const MaxNameDots = 8

// AppendPart returns d extended by one more trailing part, whose own text
// contains dots dots; delimited reports that the part is a delimited
// identifier. ok is false when a dot inside a part cannot be recorded.
func (d NameDots) AppendPart(dots int, delimited bool) (out NameDots, ok bool) {
	if d != 0 {
		if dots+1 >= MaxNameDots || d>>uint(MaxNameDots-dots-1) != 0 {
			return 0, false
		}
		out = d << uint(dots+1)
	}
	if delimited && dots > 0 {
		if dots > MaxNameDots {
			return 0, false
		}
		out |= NameDots(1<<uint(dots) - 1)
	}
	return out, true
}

// inner reports whether dot i of the full name is text of a part.
func (d NameDots) inner(i int) bool { return i < MaxNameDots && d&(1<<uint(i)) != 0 }

// partCount returns the number of parts of name, which is followed by after
// more dots in the full name.
func (d NameDots) partCount(name string, after int) int {
	dots := strings.Count(name, ".")
	n := dots + 1
	for i := 0; d != 0 && i < dots; i++ {
		if d.inner(after + i) {
			n--
		}
	}
	return n
}

// cutPart splits the first part off name, which has dots dots and is followed
// by after more in the full name. more reports that a separator followed the
// part; rest then has left dots.
func (d NameDots) cutPart(name string, dots, after int) (part, rest string, left int, more bool) {
	from := 0
	for {
		i := strings.IndexByte(name[from:], '.')
		if i < 0 {
			return name, "", 0, false
		}
		i += from
		dots--
		if !d.inner(after + dots) {
			return name[:i], name[i+1:], dots, true
		}
		from = i + 1
	}
}

// valid returns d when every part of name with a dot in its text is marked as
// delimited in q, and 0 otherwise: d then describes a name since replaced.
// name is followed by after more dots in the full name, and its last part is
// part last of it.
func (d NameDots) valid(name string, q NameQuote, after, last int) NameDots {
	if d == 0 {
		return 0
	}
	idx := last + d.partCount(name, after) - 1
	for dots, more := strings.Count(name, "."), true; more; idx-- {
		var part string
		part, name, dots, more = d.cutPart(name, dots, after)
		if strings.IndexByte(part, '.') >= 0 && !q.Part(idx) {
			return 0
		}
	}
	return d
}

// PartCount returns the number of parts of a dotted name whose delimiters are
// recorded in q and d.
func (d NameDots) PartCount(name string, q NameQuote) int {
	if q.WholeFor(name) {
		return 1
	}
	return d.valid(name, q, 0, 0).partCount(name, 0)
}

// QuoteQualifiedNameDots returns a dotted table or view name as
// QuoteQualifiedNameWith does, writing a part with dots in its text (d) as
// one delimited part.
func QuoteQualifiedNameDots(name string, q NameQuote, d NameDots) string {
	if d == 0 {
		return QuoteQualifiedNameWith(name, q)
	}
	buf := getBuf()
	defer putBuf(buf)
	writeQualifiedNameDots(buf, name, q, d)
	return buf.String()
}

// NameDots returns the dots of Table + "." + Name that are text of a part.
func (i *Identifier) NameDots() NameDots { return i.dots }

// SetNameDots records the dots of Table + "." + Name that are text of a part.
func (i *Identifier) SetNameDots(d NameDots) { i.dots = d }

// NameDots returns the dots of Name that are text of a part.
func (f *FunctionCall) NameDots() NameDots { return f.dots }

// SetNameDots records the dots of Name that are text of a part.
func (f *FunctionCall) SetNameDots(d NameDots) { f.dots = d }

// NameDots returns the dots of Name that are text of a part.
func (t *TableReference) NameDots() NameDots {
	if t.Modifiers == nil {
		return 0
	}
	return t.Modifiers.nameDots
}

// SetNameDots records the dots of Name that are text of a part, allocating
// Modifiers when d needs it.
func (t *TableReference) SetNameDots(d NameDots) {
	if t.Modifiers == nil {
		if d == 0 {
			return
		}
		t.Modifiers = &TableModifiers{}
	}
	t.Modifiers.nameDots = d
}

// TableDots returns the dots of Tables[i] that are text of a part.
func (f *ForClause) TableDots(i int) NameDots {
	if i < len(f.tableDots) {
		return f.tableDots[i]
	}
	return 0
}

// SetTableDots records the dots of Tables[i] that are text of a part.
func (f *ForClause) SetTableDots(i int, d NameDots) {
	if i >= len(f.tableDots) {
		if d == 0 {
			return
		}
		f.tableDots = append(f.tableDots, make([]NameDots, i+1-len(f.tableDots))...)
	}
	f.tableDots[i] = d
}
