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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// planNamed translates named parameters: SQLite $1..$n to PostgreSQL and
// Redshift, SQLite names spelled as numbers to Oracle and Snowflake, and the
// named forms of SQLite, Oracle and BigQuery to each other's spelling.
func (ps *paramStage) planNamed(named []int) []*UnsupportedConstructError {
	if ps.from == dOracle && bindsPositionally(ps.to) {
		if allNumberNames(ps.toks, named) {
			return ps.planOracleNumbers(named)
		}
		if hasNumberName(ps.toks, named) {
			var num, other *paramTok
			for _, i := range named {
				t := &ps.toks[i]
				if _, ok := digitsValue(t.text[1:]); ok {
					if num == nil {
						num = t
					}
				} else if other == nil {
					other = t
				}
			}
			return []*UnsupportedConstructError{ps.refuse(other, fmt.Sprintf("the statement mixes numbered and named bind variables (%s and %s), and %s binds only positional parameters",
				num.text, other.text, ps.to), "use :1..:n only")}
		}
	}
	switch ps.to {
	case dPostgres, dRedshift:
		return ps.planSQLiteDollarNumbers(named)
	case dMySQL, dMariaDB:
		t := &ps.toks[named[0]]
		return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s is not supported in %s: %s binds only positional ? parameters", ps.describe(t), ps.to, ps.to),
			"rename the parameters for the target's driver")}
	case dSnowflake:
		// Only SQLite names spelled as numbers carry: Oracle :n binds by
		// name or by position depending on the driver.
		if ps.from != dSQLite || !hasNumberName(ps.toks, named) {
			t := &ps.toks[named[0]]
			return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s is not supported in %s: %s binds only positional ? and :n parameters", ps.describe(t), ps.to, ps.to),
				"rename the parameters for the target's driver")}
		}
	}
	if (ps.to == dOracle || ps.to == dSnowflake) && ps.from == dSQLite && hasNumberName(ps.toks, named) {
		return ps.planNumberedNames(named)
	}
	var prefix byte
	switch ps.to {
	case dOracle:
		prefix = ':'
	case dBigQuery:
		prefix = '@'
	}
	var found []*UnsupportedConstructError
	canon := map[string]string{}        // source identity -> first spelling
	targetKey := map[string]*paramTok{} // target identity -> first token
	srcKey := map[string]string{}       // target identity -> source identity
	for _, i := range named {
		t := &ps.toks[i]
		name := t.text[1:]
		sk := ps.sourceIdentity(t.text)
		if c, ok := canon[sk]; ok {
			name = c
		} else {
			canon[sk] = name
		}
		p := prefix
		if ps.to == dSQLite {
			p = t.text[0]
		}
		out := string(p) + name
		if why := bindNameProblem(ps.to, name); why != "" {
			msg := fmt.Sprintf("%s would become %s, which %s does not accept as %s", ps.describe(t), out, ps.to, why)
			if out == t.text {
				msg = fmt.Sprintf("%s is not valid in %s, which does not accept it as %s", ps.describe(t), ps.to, why)
			}
			found = append(found, ps.refuse(t, msg,
				"rename the parameter (a letter first, not a reserved word)"))
			continue
		}
		tk := out
		if ps.to != dSQLite {
			tk = string(p) + strings.ToUpper(name)
		}
		if prev, ok := targetKey[tk]; ok && srcKey[tk] != sk {
			found = append(found, ps.refuse(t, fmt.Sprintf("%s parameters %s and %s are different parameters, but both would become %s in %s",
				dialectName(ps.from), prev.text, t.text, out, ps.to), "give each parameter its own name"))
			continue
		}
		if _, ok := targetKey[tk]; !ok {
			targetKey[tk], srcKey[tk] = &paramTok{text: t.text}, sk
		}
		t.setText(out)
	}
	return found
}

// bindsPositionally reports whether the target binds parameters by number
// or position only ($n, ?, Snowflake :N), with no named form.
func bindsPositionally(to keywords.SQLDialect) bool {
	switch to {
	case dPostgres, dRedshift, dMySQL, dMariaDB, dBigQuery, dSnowflake:
		return true
	}
	return false
}

// allNumberNames reports whether every parameter in named is spelled as a
// number (:1, and :01 too).
func allNumberNames(toks []paramTok, named []int) bool {
	for _, i := range named {
		if _, ok := digitsValue(toks[i].text[1:]); !ok {
			return false
		}
	}
	return true
}

// planOracleNumbers carries Oracle :1..:n to a target that binds by number
// or position. Oracle binds :n by name or by position depending on the
// driver (EXECUTE IMMEDIATE ... USING binds by position: :1 OR :1 takes two
// values), and the two agree only when the k-th bind variable is :k, each
// used once. Then they are positional parameters 1..n; anything else is
// refused rather than guessed.
func (ps *paramStage) planOracleNumbers(named []int) []*UnsupportedConstructError {
	seen := map[string]bool{}
	for j, i := range named {
		t := &ps.toks[i]
		n, canonical := numberName(t.text)
		var why string
		switch {
		case !canonical:
			why = t.text + " has a leading zero"
		case seen[t.text]:
			why = t.text + " is used more than once"
		case n != j+1:
			why = fmt.Sprintf("%s is not bind variable %d", t.text, j+1)
		}
		if why != "" {
			return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s cannot be carried to %s: Oracle binds :n by name or by position depending on the driver, which agree only when :1..:n are each used once, in order, and %s",
				ps.describe(t), ps.to, why), "use :1..:n once each, in order")}
		}
		seen[t.text] = true
	}
	return ps.planPositional(named)
}

// sourceIdentity is the key under which the source engine binds a named
// parameter: SQLite compares the whole text (:a, $a and @a differ, and so do
// :a and :A); Oracle and BigQuery compare names without case.
func (ps *paramStage) sourceIdentity(text string) string {
	if ps.from == dSQLite {
		return text
	}
	return strings.ToUpper(text[1:])
}

// planSQLiteDollarNumbers carries SQLite $1..$n to PostgreSQL and Redshift
// unchanged when SQLite's number for each (its order of first use) is the
// number PostgreSQL reads in the name.
func (ps *paramStage) planSQLiteDollarNumbers(named []int) []*UnsupportedConstructError {
	for _, i := range named {
		t := &ps.toks[i]
		n, ok := dollarNumber(t.text)
		if ps.from != dSQLite || !ok || strconv.Itoa(n) != t.text[1:] {
			return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s is not supported in %s: %s binds only positional $n parameters", ps.describe(t), ps.to, ps.to),
				"rename the parameters for the target's driver")}
		}
	}
	if e := ps.checkFirstUseNumbers(named, "$"); e != nil {
		return []*UnsupportedConstructError{e}
	}
	return nil
}

// numberName returns the number a named parameter spells (SQLite $1, :1,
// @1), when its name is a canonical decimal number.
func numberName(text string) (int, bool) {
	n, ok := digitsValue(text[1:])
	return n, ok && strconv.Itoa(n) == text[1:]
}

// hasNumberName reports whether a named parameter in named is spelled as a
// number (any digits, so :01 counts too).
func hasNumberName(toks []paramTok, named []int) bool {
	for _, i := range named {
		if _, ok := digitsValue(toks[i].text[1:]); ok {
			return true
		}
	}
	return false
}

// checkFirstUseNumbers checks SQLite named parameters spelled as numbers for
// a target that reads the number as the parameter's position: SQLite numbers
// named parameters by first use, so the k-th distinct name must be k. It
// sets each token's index.
func (ps *paramStage) checkFirstUseNumbers(named []int, prefix string) *UnsupportedConstructError {
	first := map[string]int{}
	for _, i := range named {
		t := &ps.toks[i]
		n, _ := numberName(t.text)
		if n < 1 {
			return ps.refuse(t, fmt.Sprintf("%s cannot be carried to %s, which numbers parameters from 1", ps.describe(t), ps.to),
				"number the parameters from 1")
		}
		if k, seen := first[t.text]; seen {
			t.index = k
			continue
		}
		k := len(first) + 1
		first[t.text] = k
		t.index = n
		if k != n {
			return ps.refuse(t, fmt.Sprintf("SQLite numbers %s as parameter %d (by first use), but %s reads it as parameter %d", t.text, k, ps.to, n),
				"use "+prefix+"1.."+prefix+"n in order of first use, or ? parameters")
		}
	}
	return nil
}

// planNumberedNames carries SQLite parameters named by a number ($1, :1,
// @1) to Oracle :n and Snowflake ? or :N. The names must be 1..n in order of
// first use (SQLite's numbering). Oracle binds :n by position like ?, so
// each must also be used once, in order, in the output as well; Snowflake :N
// binds by number.
func (ps *paramStage) planNumberedNames(named []int) []*UnsupportedConstructError {
	var num, other *paramTok
	for _, i := range named {
		t := &ps.toks[i]
		_, canonical := numberName(t.text)
		_, digits := digitsValue(t.text[1:])
		switch {
		case canonical:
			if num == nil {
				num = t
			}
		case digits:
			return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("%s has a leading zero, so it is not a parameter number %s can bind", ps.describe(t), ps.to),
				"number the parameters 1..n without leading zeros")}
		case other == nil:
			other = t
		}
	}
	if num != nil && other != nil {
		t := other
		if before(num.pos, other.pos) {
			t = num
		}
		return []*UnsupportedConstructError{ps.refuse(t, fmt.Sprintf("the statement mixes numbered and named parameters (%s and %s), which %s cannot bind the same way",
			num.text, other.text, ps.to), "use one kind of parameter")}
	}
	if e := ps.checkFirstUseNumbers(named, ps.toks[named[0]].text[:1]); e != nil {
		return []*UnsupportedConstructError{e}
	}
	if !bindsByNumber(ps.to) {
		used := map[int]int{}
		for _, i := range named {
			if _, ok := used[ps.toks[i].index]; !ok {
				used[ps.toks[i].index] = i
			}
		}
		if e := ps.checkOccurrenceOrder(named, used); e != nil {
			return []*UnsupportedConstructError{e}
		}
	}
	ps.markAll(named)
	return nil
}
