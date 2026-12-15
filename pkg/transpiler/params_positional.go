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
	"strconv"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// planStatement decides the translation of one statement's bind parameters
// (token indexes in source order). It records the result in the tokens and
// returns the refusals.
func (ps *paramStage) planStatement(idx []int) []*UnsupportedConstructError {
	var pos, named []int
	for _, i := range idx {
		if ps.toks[i].class == pcNamed {
			named = append(named, i)
		} else {
			pos = append(pos, i)
		}
	}
	for _, i := range pos {
		if e := ps.zeroParam(&ps.toks[i]); e != nil {
			return []*UnsupportedConstructError{e}
		}
	}
	if ps.keeps() {
		// Kept as written. Plain ? parameters bind by occurrence, so the
		// output must still list them in the source order.
		if len(pos) > 0 && allPlainQuestionMarks(ps.toks, pos) {
			ps.numberPositional(pos)
			ps.markAll(pos)
		}
		return nil
	}
	if r := noBindReason(ps.to); r != "" {
		t := &ps.toks[idx[0]]
		return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s is not supported in %s: %s", ps.describe(t), ps.to, r),
			"rewrite the parameters for the target's driver")}
	}
	if e := ps.mixedSnowflakeForms(pos); e != nil {
		return []*UnsupportedConstructError{e}
	}
	for _, i := range pos {
		if e := ps.paddedSnowflakeNumber(&ps.toks[i]); e != nil {
			return []*UnsupportedConstructError{e}
		}
	}
	if len(pos) > 0 && len(named) > 0 {
		t := &ps.toks[named[0]]
		if ps.toks[pos[0]].pos.Line < t.pos.Line || (ps.toks[pos[0]].pos.Line == t.pos.Line && ps.toks[pos[0]].pos.Column < t.pos.Column) {
			t = &ps.toks[pos[0]]
		}
		return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("the statement mixes positional and named parameters (%s and %s), which %s cannot bind the same way",
			ps.toks[pos[0]].text, ps.toks[named[0]].text, ps.to), "use one kind of parameter")}
	}
	if len(pos) > 0 {
		return ps.planPositional(pos)
	}
	return ps.planNamed(named)
}

// zeroParam refuses parameter number 0 ($0, ?0, Snowflake :0): PostgreSQL
// reports "there is no parameter $0", SQLite "variable number must be
// between ?1 and ...", and no engine binds it.
func (ps *paramStage) zeroParam(t *paramTok) *UnsupportedConstructError {
	if t.class != pcIndexed {
		return nil
	}
	if n, ok := digitsValue(t.text[1:]); !ok || n != 0 {
		return nil
	}
	return ps.refuse(t, fmt.Sprintf("%s is not valid: %s parameters start at %s1", ps.describe(t), dialectName(ps.from), t.text[:1]),
		"number the parameters from 1")
}

// paddedSnowflakeNumber refuses a Snowflake :N written with a leading zero
// (:01). Snowflake documents numeric binding as :1..:n and does not say
// whether :01 is parameter 1, so it is not translated by guess.
func (ps *paramStage) paddedSnowflakeNumber(t *paramTok) *UnsupportedConstructError {
	if ps.from != dSnowflake || t.class != pcIndexed || len(t.text) < 3 || t.text[1] != '0' {
		return nil
	}
	return ps.refuse(t, fmt.Sprintf("%s has a leading zero, which Snowflake numeric binding does not define", ps.describe(t)),
		"write the parameters as :1..:n without leading zeros")
}

// mixedSnowflakeForms refuses a Snowflake statement that uses both ? (the
// next parameter) and :N (parameter N): the connectors take one binding
// style per statement, so the numbering of the mix is not defined.
func (ps *paramStage) mixedSnowflakeForms(pos []int) *UnsupportedConstructError {
	if ps.from != dSnowflake {
		return nil
	}
	var q, n *paramTok
	for _, i := range pos {
		t := &ps.toks[i]
		if t.class == pcPositional && q == nil {
			q = t
		} else if t.class == pcIndexed && n == nil {
			n = t
		}
	}
	if q == nil || n == nil {
		return nil
	}
	t := n
	if before(q.pos, n.pos) {
		t = q
	}
	return ps.refuse(t, fmt.Sprintf("the statement mixes ? and :n parameters (%s and %s), which Snowflake numbers differently", q.text, n.text),
		"use one kind of parameter")
}

// keeps reports whether the target keeps the source's parameters and
// variables as written: the same family (MySQL and MariaDB, PostgreSQL and
// Redshift) or the generic dialect, which binds nothing of its own.
func (ps *paramStage) keeps() bool {
	return sameFamily(ps.from, ps.to) || ps.to == dGeneric
}

// allPlainQuestionMarks reports whether every parameter in pos is a plain ?.
func allPlainQuestionMarks(toks []paramTok, pos []int) bool {
	for _, i := range pos {
		if toks[i].text != "?" {
			return false
		}
	}
	return true
}

// numberPositional sets each positional or indexed parameter's number: SQLite
// gives ? the largest number so far plus one and ?NNN the number NNN; the
// other sources number ? by occurrence, and $n and Snowflake :N are n.
func (ps *paramStage) numberPositional(pos []int) {
	maxN, next := 0, 0
	for _, i := range pos {
		t := &ps.toks[i]
		switch {
		case t.class == pcIndexed && (t.text[0] == '?' || t.text[0] == ':'):
			t.index, _ = digitsValue(t.text[1:])
		case t.class == pcIndexed:
			t.index, _ = dollarNumber(t.text)
		case ps.from == dSQLite:
			t.index = maxN + 1
		default:
			next++
			t.index = next
		}
		maxN = max(maxN, t.index)
	}
}

func (ps *paramStage) planPositional(pos []int) []*UnsupportedConstructError {
	ps.numberPositional(pos)
	// Every number from 1 to the largest must be used: PostgreSQL cannot
	// infer the type of an unused parameter, and ? has no way to skip one.
	used := map[int]int{}
	maxN := 0
	for _, i := range pos {
		t := &ps.toks[i]
		if _, ok := used[t.index]; !ok {
			used[t.index] = i
		}
		maxN = max(maxN, t.index)
	}
	for n := 1; n <= maxN; n++ {
		if _, ok := used[n]; !ok {
			t := &ps.toks[pos[0]]
			for _, i := range pos {
				if ps.toks[i].index > n {
					t = &ps.toks[i]
					break
				}
			}
			return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s cannot be carried to %s: parameter %d is never used", ps.describe(t), ps.to, n),
				"number the parameters from 1 without gaps")}
		}
	}
	switch ps.to {
	case dPostgres, dRedshift:
		for _, i := range pos {
			ps.toks[i].setText("$" + strconv.Itoa(ps.toks[i].index))
		}
		return nil
	}
	// SQLite ?NNN and Snowflake :N bind by number, so the order and repeats
	// of the source need no check; the others bind by occurrence.
	if !bindsByNumber(ps.to) {
		if e := ps.checkOccurrenceOrder(pos, used); e != nil {
			return []*UnsupportedConstructError{e}
		}
	}
	ps.markAll(pos)
	return nil
}

// bindsByNumber reports whether the target has a numbered form of ? that
// finish falls back to when the output order differs from 1..n: SQLite ?NNN
// and Snowflake :N.
func bindsByNumber(to keywords.SQLDialect) bool {
	return to == dSQLite || to == dSnowflake
}

// checkOccurrenceOrder refuses parameters that a target binding by
// occurrence (? and Oracle :n) would bind differently: each parameter must
// be used once, in order 1..n. used maps a number to its first token.
func (ps *paramStage) checkOccurrenceOrder(pos []int, used map[int]int) *UnsupportedConstructError {
	for j, i := range pos {
		t := &ps.toks[i]
		if t.index == j+1 {
			continue
		}
		first := &ps.toks[used[t.index]]
		why := fmt.Sprintf("%s is used more than once", t.text)
		if first == t {
			if k, ok := used[j+1]; ok {
				why = fmt.Sprintf("%s is used before %s", t.text, ps.toks[k].text)
			} else {
				why = fmt.Sprintf("%s is not parameter %d", t.text, j+1)
			}
		}
		return ps.refuse(t, fmt.Sprintf("%s cannot be written for %s, which binds parameters by position: %s", ps.describe(t), ps.to, why),
			"use each parameter once, in order")
	}
	return nil
}
