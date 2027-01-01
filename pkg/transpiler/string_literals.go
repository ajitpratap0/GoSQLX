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

package transpiler

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/ajitpratap0/GoSQLX/pkg/internal/reflplan"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// retargetStringLiterals rewrites every string literal under node so the
// formatter writes it with the target dialect's rules and the literal keeps
// its value there.
//
// The parser records how the SOURCE dialect reads a literal (whether a
// backslash escapes, and introducers such as E'..', q'[..]' or _utf8mb4'..').
// Written unchanged for another dialect that record is wrong: a PostgreSQL
// 'C:\dir' written for MySQL turns \d into d, and a PostgreSQL 'x\' followed
// by more text closes early in MySQL, so the rest of the statement would run
// as code. So each literal gets the target's backslash mode and loses any
// introducer the target does not have; the decoded value is unchanged and is
// re-escaped for the target when written.
//
// A value the target cannot spell in a plain literal is refused rather than
// written with a different value (see unrepresentable).
func retargetStringLiterals(node ast.Node, from, to keywords.SQLDialect) error {
	target := dialect.Parse(string(to))
	esc := target.StringEscape()
	// Only Oracle and SQL Server have a second character set.
	national := from == to || mysqlFamily(from) && mysqlFamily(to) || to == dOracle || to == dSQLServer || to == dGeneric || to == ""
	var err error
	seen := getSeen()
	defer putSeen(seen)
	forEachLiteral(reflect.ValueOf(node), seen, func(lit *ast.LiteralValue) {
		if err != nil || !strings.EqualFold(lit.Type, "string") {
			return
		}
		if lit.DialectExtras().Prefix == "B" && (target == dialect.SQLite || target == dialect.SQLServer) && from != to {
			// They read B'101' as a column B with the alias 101.
			err = &UnsupportedConstructError{Construct: "bit literal B'...'", Pos: lit.SourcePos(), Target: to, Hint: "write its value as a whole number"}
			return
		}
		if p := lit.DialectExtras().Prefix; (p == "b" || p == "rb") && target != dialect.BigQuery {
			// A BigQuery bytes literal (the parser writes its prefix in lower
			// case; a MySQL bit string is B'..') is a BYTES value, not text;
			// no other dialect's string or bit-string literal means the same.
			err = fmt.Errorf("BigQuery bytes literal %s'...' has no equivalent in %s", lit.DialectExtras().Prefix, to)
			return
		}
		retargetPrefix(lit, national, target)
		if target != dialect.MySQL && target != dialect.MariaDB {
			lit.SetRawControl(false)
		}
		lit.SetBackslashQuote(target == dialect.BigQuery)
		if lit.DialectExtras().Prefix == "E" || lit.DialectExtras().Prefix == "e" {
			// A kept E'..' is always written with escapes.
			lit.SetRawBackslash(false)
		} else {
			lit.SetRawBackslash(esc == dialect.StringEscapeNone)
		}
		text, ok := lit.Value.(string)
		if !ok {
			return
		}
		if c, bad := unrepresentable(lit, esc, text); bad {
			err = fmt.Errorf("string literal contains the control character %U, which %s cannot represent in a string literal", c, to)
		}
	})
	// A typed literal (DATE '...') is written raw only for a target that
	// reads backslashes as ordinary characters.
	ast.Inspect(node, func(n ast.Node) bool {
		if t, ok := n.(*ast.TypedLiteral); ok && t != nil {
			t.RawBackslash = esc == dialect.StringEscapeNone
		}
		return true
	})
	return err
}

// unrepresentable reports a NUL or Ctrl-Z in text that the writer cannot
// spell for the target: a dialect without backslash escapes has no NUL (the
// writer would drop it); the writer spells NUL as \0 and Ctrl-Z as \Z, which
// only MySQL reads back exactly (ClickHouse keeps \Z as two characters,
// Snowflake reads \0 followed by digits as an octal escape and \Z as Z, and
// a tokenizer with no dialect rejects both). An E'..' literal spells them
// \000 and raw, which PostgreSQL reads back, and a BigQuery bytes literal
// b'..' as \xhh.
func unrepresentable(lit *ast.LiteralValue, esc dialect.StringEscape, text string) (rune, bool) {
	if lit.DialectExtras().Prefix == "E" || lit.DialectExtras().Prefix == "e" {
		return 0, false
	}
	if lit.DialectExtras().Prefix == "b" && esc == dialect.StringEscapeBigQuery {
		// A BigQuery bytes literal spells every control byte as \xhh.
		return 0, false
	}
	hasNUL := strings.IndexByte(text, 0) >= 0
	hasSUB := strings.IndexByte(text, 0x1a) >= 0
	switch {
	case lit.DialectExtras().RawBackslash:
		return 0, hasNUL
	case esc == dialect.StringEscapeMySQL:
		return 0, false
	case esc == dialect.StringEscapeLenient, esc == dialect.StringEscapeBigQuery:
		return 0x1a, hasSUB
	case hasNUL:
		return 0, true
	default:
		return 0x1a, hasSUB
	}
}

// retargetPrefix drops a string introducer the target dialect lacks. Only
// introducers that are pure spelling are dropped (the decoded value already
// holds the text): PostgreSQL E'..', Oracle q'[..]', N'..' and a MySQL
// character-set introducer outside the MySQL family. X and B change the
// literal's type and are kept.
func retargetPrefix(lit *ast.LiteralValue, national bool, target dialect.Dialect) {
	switch p := lit.DialectExtras().Prefix; {
	case p == "":
	case p == "E" || p == "e":
		if target != dialect.PostgreSQL {
			lit.EnsureExtras().Prefix = ""
		}
	case p == "q" || p == "Q":
		if target != dialect.Oracle {
			lit.EnsureExtras().Prefix = ""
		}
	case strings.EqualFold(p, "nq"):
		// Oracle nq'[..]' is a national string: N'..' elsewhere.
		if target != dialect.Oracle {
			lit.EnsureExtras().Prefix = "N"
			retargetPrefix(lit, national, target)
		}
	case p == "N" || p == "n":
		// Without a second character set a plain literal holds the same text. PostgreSQL reads N'a ' as
		// character, whose trailing blanks do not count, and MySQL reads N'..'
		// as utf8mb3, which has no characters of four bytes.
		// https://www.postgresql.org/docs/current/datatype-character.html
		// https://dev.mysql.com/doc/refman/8.4/en/charset-national.html
		// https://learn.microsoft.com/en-us/sql/t-sql/data-types/constants-transact-sql#unicode-strings
		if !national {
			lit.EnsureExtras().Prefix = ""
		}
	case p == "r" || p == "R":
		// BigQuery raw string: the value is the text between the quotes.
		if target != dialect.BigQuery {
			lit.EnsureExtras().Prefix = ""
		}
	case p[0] == '_':
		if target != dialect.MySQL && target != dialect.MariaDB {
			lit.EnsureExtras().Prefix = ""
		}
	}
}

var literalType = reflect.TypeFor[ast.LiteralValue]()

// seenPtr identifies a visited pointer. The type is part of the key because
// a struct and its first field share an address.
type seenPtr struct {
	t reflect.Type
	p uintptr
}

// maxPooledSeen caps the visited sets kept in seenPool: a set that grew past
// it on an unusually large tree is left to the GC rather than pinned.
const maxPooledSeen = 8192

// seenSet is a set of visited pointers: a hash table with linear probing. A
// slot is in use only while its gen is the set's, so emptying a set that a
// large tree made grow costs a short statement nothing. The zero value is an
// empty set.
type seenSet struct {
	slots []seenSlot // length zero or a power of two, at most half in use
	n     int
	gen   uint32
}

type seenSlot struct {
	key seenPtr
	gen uint32
}

// add adds key and reports whether it was new.
func (s *seenSet) add(key seenPtr) bool {
	if 2*(s.n+1) > len(s.slots) {
		s.grow()
	}
	sl := s.slot(key)
	if sl.gen == s.gen {
		return false
	}
	*sl = seenSlot{key, s.gen}
	s.n++
	return true
}

// slot returns the slot that holds key, or the free one where it belongs.
func (s *seenSet) slot(key seenPtr) *seenSlot {
	mask := uint64(len(s.slots) - 1)
	// Fibonacci hashing: the low bits of a pointer are mostly alike, and the
	// high half of the product depends on all of them.
	for i := uint64(key.p) * 0x9E3779B97F4A7C15 >> 32; ; i++ {
		sl := &s.slots[i&mask]
		if sl.gen != s.gen || sl.key == key {
			return sl
		}
	}
}

// grow doubles the table. It also starts a set's first generation, because a
// new slot has generation zero.
func (s *seenSet) grow() {
	old, gen := s.slots, s.gen
	s.slots, s.gen = make([]seenSlot, max(128, 2*len(old))), 1
	for i := range old {
		if old[i].gen == gen {
			*s.slot(old[i].key) = seenSlot{old[i].key, 1}
		}
	}
}

// reset empties s.
func (s *seenSet) reset() {
	s.n = 0
	s.gen++
	if s.gen == 0 { // wrapped around: old generations would come back
		clear(s.slots)
		s.gen = 1
	}
}

// seenPool recycles the visited sets of the reflective walks (hazardWalk.run,
// retargetStringLiterals, paramStage.bind): each pass used to allocate one
// and grow it to an entry per pointer node of the tree.
var seenPool = sync.Pool{New: func() any { return new(seenSet) }}

// getSeen returns an empty visited set. Return it with putSeen (deferred), and
// do not keep a reference after that.
func getSeen() *seenSet {
	if s, ok := seenPool.Get().(*seenSet); ok {
		return s
	}
	return new(seenSet)
}

// putSeen empties s and returns it to the pool, unless it is nil or holds more
// than maxPooledSeen entries.
func putSeen(s *seenSet) {
	if s == nil || s.n > maxPooledSeen {
		return
	}
	s.reset()
	seenPool.Put(s)
}

// forEachLiteral calls f for every *ast.LiteralValue reachable from v through
// exported fields, slices, arrays, maps, pointers and interfaces. It uses
// reflection rather than Node.Children so a literal held by a node whose
// Children list is incomplete is still retargeted: one missed literal would
// keep the source escaping. seen guards against shared or cyclic pointers.
// An explicit stack preserves pre-order without consuming the goroutine stack.
func forEachLiteral(v reflect.Value, seen *seenSet, f func(*ast.LiteralValue)) {
	type item struct {
		v reflect.Value
		p *reflplan.Plan
	}
	if !v.IsValid() {
		return
	}
	var small [64]item
	stack := append(small[:0], item{v, reflplan.Of(v.Type())})
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		v, p := it.v, it.p
		stack = stack[:len(stack)-1]
		switch v.Kind() {
		case reflect.Interface:
			if !v.IsNil() {
				e := v.Elem()
				stack = append(stack, item{e, reflplan.Of(e.Type())})
			}
		case reflect.Pointer:
			if v.IsNil() {
				continue
			}
			if !seen.add(seenPtr{p.Type, v.Pointer()}) {
				continue
			}
			if p.Elem.Type == literalType {
				if lit, ok := v.Interface().(*ast.LiteralValue); ok {
					f(lit)
				}
				continue
			}
			stack = append(stack, item{v.Elem(), p.Elem})
		case reflect.Struct:
			if p.Type == literalType {
				if v.CanAddr() {
					if lit, ok := v.Addr().Interface().(*ast.LiteralValue); ok {
						f(lit)
					}
				}
				continue
			}
			for _, fp := range slices.Backward(p.Fields) {

				stack = append(stack, item{v.Field(fp.Index), fp.Plan})
			}
		case reflect.Slice, reflect.Array:
			if !p.Elem.Reach {
				continue
			}
			for i := v.Len() - 1; i >= 0; i-- {
				stack = append(stack, item{v.Index(i), p.Elem})
			}
		case reflect.Map:
			if !p.Elem.Reach {
				continue
			}
			iter := v.MapRange()
			start := len(stack)
			for iter.Next() {
				stack = append(stack, item{iter.Value(), p.Elem})
			}
			// Preserve this iterator's order with a LIFO stack.
			for i, j := start, len(stack)-1; i < j; i, j = i+1, j-1 {
				stack[i], stack[j] = stack[j], stack[i]
			}
		}
	}
}
