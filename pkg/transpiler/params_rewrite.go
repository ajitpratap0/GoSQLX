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

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func (t *paramTok) setText(s string) {
	for _, l := range t.lits {
		l.Value = s
	}
	t.text = s
}

// markAll gives each parameter a marker ($m) in place of its text: the
// output order is known only after rendering (finish).
// Each literal of a token gets its own marker, so a parameter the tree holds
// twice is noticed.
func (ps *paramStage) markAll(pos []int) {
	for _, i := range pos {
		for _, l := range ps.toks[i].lits {
			ps.marks = append(ps.marks, paramMark{tok: i, lit: l})
		}
	}
}

// apply writes the markers into the tree.
func (ps *paramStage) apply() {
	for m, mk := range ps.marks {
		mk.lit.Value = "$" + strconv.Itoa(ps.markBase+m)
	}
}

// finish checks that the rendered output binds the marked parameters in
// order and writes their final spelling: ? (MySQL, MariaDB, BigQuery,
// SQLite, Snowflake), :n (Oracle), or, when the order changed, ?NNN for
// SQLite and :N for Snowflake.
func (ps *paramStage) finish(out string) (string, error) {
	if len(ps.marks) == 0 {
		return out, nil
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(ps.to)
	tokens, err := tkz.Tokenize([]byte(out))
	if err != nil {
		t := &ps.toks[ps.marks[0].tok]
		return "", ps.refuse(t, fmt.Sprintf("the %s output could not be read back to place its parameters", ps.to), "")
	}
	type hit struct {
		tok        int // index into ps.toks
		start, end models.Location
	}
	var hits []hit
	count := make([]int, len(ps.marks))
	for i := range tokens {
		tok := &tokens[i]
		if tok.Token.Type != models.TokenTypePlaceholder {
			continue
		}
		n, ok := dollarNumber(tok.Token.Value)
		if !ok || n < ps.markBase || n >= ps.markBase+len(ps.marks) {
			continue
		}
		count[n-ps.markBase]++
		hits = append(hits, hit{tok: ps.marks[n-ps.markBase].tok, start: tok.Start, end: tok.End})
	}
	reorder := func(t *paramTok) error {
		qm := ""
		if ps.to != dOracle {
			qm = "? "
		}
		return ps.refuse(t, fmt.Sprintf("the %s output would bind the %sparameters in a different order than the source (for example LIMIT offset, count)", ps.to, qm),
			"bind the values in the output's order, or write the clause so the parameters appear in that order")
	}
	for k, c := range count {
		if c != 1 {
			return "", reorder(&ps.toks[ps.marks[k].tok])
		}
	}
	// A rewrite that copies an expression (MySQL has no NULLS FIRST, so the
	// sort key is written twice) writes a source parameter more than once;
	// a positional bind would need its value twice.
	perTok := make(map[int]int, len(hits))
	for _, h := range hits {
		if perTok[h.tok]++; perTok[h.tok] > 1 && !bindsByNumber(ps.to) {
			return "", ps.refuse(&ps.toks[h.tok],
				fmt.Sprintf("the %s output writes the parameter more than once (a rewrite for %s copies the expression that holds it)", ps.to, ps.to),
				"move the parameter out of the expression, for example into a derived table column")
		}
	}
	// Per statement, the output must list parameters 1..n once each.
	next := map[int]int{}
	inOrder := map[int]bool{}
	var firstBad *paramTok
	for _, h := range hits {
		t := &ps.toks[h.tok]
		if _, ok := inOrder[t.stmt]; !ok {
			inOrder[t.stmt] = true
		}
		next[t.stmt]++
		if t.index != next[t.stmt] && inOrder[t.stmt] {
			inOrder[t.stmt] = false
			if firstBad == nil || before(t.pos, firstBad.pos) {
				firstBad = t
			}
		}
	}
	if firstBad != nil && !bindsByNumber(ps.to) {
		return "", reorder(firstBad)
	}
	lineStart := []int{0}
	for i := 0; i < len(out); i++ {
		if out[i] == '\n' {
			lineStart = append(lineStart, i+1)
		}
	}
	offset := func(l models.Location) int {
		if l.Line < 1 || l.Line > len(lineStart) {
			return -1
		}
		return lineStart[l.Line-1] + l.Column - 1
	}
	var b strings.Builder
	b.Grow(len(out))
	last := 0
	for _, h := range hits {
		s, e := offset(h.start), offset(h.end)
		if s < last || e < s || e > len(out) {
			return "", reorder(&ps.toks[h.tok])
		}
		t := &ps.toks[h.tok]
		b.WriteString(out[last:s])
		switch {
		case ps.to == dOracle:
			b.WriteString(":" + strconv.Itoa(t.index))
		case ps.to == dSQLite && !inOrder[t.stmt]:
			b.WriteString("?" + strconv.Itoa(t.index))
		case ps.to == dSnowflake && !inOrder[t.stmt]:
			b.WriteString(":" + strconv.Itoa(t.index))
		default:
			b.WriteString("?")
		}
		last = e
	}
	b.WriteString(out[last:])
	return b.String(), nil
}
