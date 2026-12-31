// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// tsqlNestState lets the typed T-SQL containers of one outermost block share
// work. Without it each nesting level rescanned and re-rendered its whole
// subtree, so the cost grew with depth times length.
//
// For the outermost container it holds
//   - the source text of the whole block with the offset of every token in
//     it, so a nested container's Text is a substring of it and no level
//     renders tokens again, and
//   - the END that matches each BEGIN, recorded by the scan of the enclosing
//     body, so a nested body does not scan its subtree again.
type tsqlNestState struct {
	active bool
	base   int // index of the first token of the outermost block

	text string
	offs []int // start and end offset in text of token base+i: offs[2i], offs[2i+1]

	// closes[i] is 1 + the index of the END matching the BEGIN at base+i, or
	// 0 when none was recorded.
	closes []int32
	stack  []tsqlOpenBlock

	// words[i] memoizes utilityWord's upper-casing of token i of a SQL
	// Server parse (see upperWord), inside and outside blocks; "" means not
	// yet computed. The words are keywords or upper-case copies, never
	// substrings of the input. Each entry is checked against the token's
	// value before it is used, so the memo lives for the whole parse: the
	// end of an outermost block keeps it, and only the per-parse reset
	// clears it (see reset).
	words []string

	// bodies stacks the statements of the block bodies being parsed, so
	// that each body allocates its slice once, at its final length (see
	// parseTSQLBodyStatements).
	bodies []ast.Statement

	// strs builds the words above and the qualified names of a SQL Server
	// parse. reset keeps it: the unused end of its chunk serves the next
	// parse.
	strs textArena
}

// tsqlOpenBlock is a block opened inside the body being scanned.
type tsqlOpenBlock struct {
	begin int // token index of its BEGIN, or -1 for CASE
	low   int // lowest net parenthesis count seen since it opened
}

// maxPooledTSQLNest is the largest scratch capacity, in tokens, Reset keeps.
const maxPooledTSQLNest = 4 * maxPooledTokenBuf

// maxTSQLWords is the number of leading tokens of a parse whose words
// upperWord memoizes; words beyond it are upper-cased every time.
const maxTSQLWords = maxPooledTSQLNest

// maxPooledTSQLWords is the largest words capacity reset keeps for the
// next parse.
const maxPooledTSQLWords = maxPooledTokenBuf

// reset is called in two places, told apart by active:
//   - deferred by parseTSQLContainer when the outermost block it began ends
//     (active is set): the block's state is cleared, and the per-parse words
//     memo is kept for the rest of the parse, so that ending a block costs
//     nothing proportional to the parse.
//   - by Parser.Reset, when no block is active: the words memo is cleared
//     too, so a pooled parser keeps no words of its last parse.
//
// The deferred call runs before Parser.Reset even when the parse fails or
// panics, so Parser.Reset finds no block active. Were it to, the memo would
// be kept: its entries are checked against the token values, so they are
// never used wrongly, and it never grows beyond maxTSQLWords.
func (n *tsqlNestState) reset() {
	endingBlock := n.active
	n.active = false
	n.text = ""
	n.stack = n.stack[:0]
	if !endingBlock {
		clear(n.words) // keeps words[len:cap] zero for growWords
		n.words = n.words[:0]
	}
	if cap(n.offs) > 2*maxPooledTSQLNest || cap(n.closes) > maxPooledTSQLNest {
		n.offs, n.closes, n.stack = nil, nil, nil
	}
	if len(n.words) == 0 && cap(n.words) > maxPooledTSQLWords {
		n.words = nil
	}
	// bodies is empty unless a body is still being parsed (an outermost
	// block inside a trigger body ends here); each body pops and clears
	// its own statements.
	if len(n.bodies) == 0 && cap(n.bodies) > maxPooledTSQLNest {
		n.bodies = nil
	}
}

// tsqlNestActive reports whether an outermost T-SQL block's shared state is
// in use.
func (p *Parser) tsqlNestActive() bool {
	return p.tsqlNest != nil && p.tsqlNest.active
}

// begin prepares the state for the outermost block made of tokens
// [start, end): it renders their text once, remembering token offsets.
func (p *Parser) tsqlNestBegin(start, end int) {
	if p.tsqlNest == nil {
		p.tsqlNest = &tsqlNestState{}
	}
	n := p.tsqlNest
	n.active = true
	n.base = start
	n.offs = n.offs[:0]
	var sb strings.Builder
	sb.Grow(p.tokenSourceLenHint(start, end))
	for i := start; i < end && i < len(p.tokens); i++ {
		tok := &p.tokens[i]
		if tok.Token.Type == models.TokenTypeEOF {
			break
		}
		if i > start && p.needsSpaceBefore(&p.tokens[i-1], tok) {
			sb.WriteByte(' ')
		}
		from := sb.Len()
		p.writeTokenSource(&sb, tok)
		n.offs = append(n.offs, from, sb.Len())
	}
	n.text = sb.String()
	if size := end - start; cap(n.closes) >= size {
		n.closes = n.closes[:size]
		clear(n.closes)
	} else {
		n.closes = make([]int32, size)
	}
	n.stack = n.stack[:0]
}

// growWords extends words to cover token index need-1. hint is the number
// of tokens of the parse; words grows to it at once, or at least doubles,
// so that a parse grows it a bounded number of times, and never beyond
// maxTSQLWords.
func (n *tsqlNestState) growWords(need, hint int) {
	size := min(max(need, hint, 2*len(n.words)), maxTSQLWords)
	if cap(n.words) >= size {
		n.words = n.words[:size] // words[len:cap] is always zero
		return
	}
	words := make([]string, size)
	copy(words, n.words)
	n.words = words
}

// text returns the source text of tokens [start, end), the same as
// renderTokenRange, taken from the outermost block's rendering when it
// covers them.
func (p *Parser) tsqlText(start, end int) string {
	if text, ok := p.tsqlNestText(start, end); ok {
		return text
	}
	return p.renderTokenRange(start, end)
}

// tsqlNestText returns the source text of tokens [start, end) from the
// outermost block's rendering, when it covers them.
func (p *Parser) tsqlNestText(start, end int) (string, bool) {
	n := p.tsqlNest
	if n == nil || !n.active || start < n.base || end <= start || 2*(end-n.base) > len(n.offs) {
		return "", false
	}
	return n.text[n.offs[2*(start-n.base)]:n.offs[2*(end-1-n.base)+1]], true
}

// tsqlViewText is tsqlNestText for a range renderTokenRange renders in the
// current token view. The rendering holds the tokens as they were when the
// outermost block began, so it is used only for ranges that lie inside the
// view and stop before its boundary token, which the view replaced with an
// EOF.
//
// This relies on token views and the outermost block's state being strictly
// nested: parseTSQLContainer begins and resets the state within one call,
// and every view is entered and left within one call, so a view entered
// inside the block is left before the block ends, and a view entered
// before it (whose boundary may lie inside the block's range) is still the
// current one, checked through viewEnd. Only the tokens of views change, by
// replacing their boundary with an EOF.
func (p *Parser) tsqlViewText(start, end int) (string, bool) {
	if end > len(p.tokens) || p.viewEnd > 0 && end >= int(p.viewEnd) {
		return "", false
	}
	return p.tsqlNestText(start, end)
}

// closeOf returns the index of the END matching the BEGIN at opener, if the
// scan of an enclosing body recorded it.
func (n *tsqlNestState) closeOf(opener int) (int, bool) {
	if n == nil {
		return 0, false
	}
	i := opener - n.base
	if !n.active || i < 0 || i >= len(n.closes) || n.closes[i] == 0 {
		return 0, false
	}
	return int(n.closes[i]) - 1, true
}

// opened and closed track the blocks a body scan passes through. A BEGIN
// that closes is recorded only when the scan of its own body would stop at
// the same END: that scan starts with no open parenthesis, so it does not
// stop at an END while one (opened inside the block) is still unclosed.
func (n *tsqlNestState) opened(begin, parens int) {
	n.stack = append(n.stack, tsqlOpenBlock{begin: begin, low: parens})
}

func (n *tsqlNestState) closed(end, parens int) {
	top := len(n.stack) - 1
	if top < 0 {
		return
	}
	blk := n.stack[top]
	n.stack = n.stack[:top]
	if blk.begin >= 0 && parens == blk.low {
		if i := blk.begin - n.base; i >= 0 && i < len(n.closes) {
			n.closes[i] = int32(end) + 1
		}
	}
	if top > 0 && blk.low < n.stack[top-1].low {
		n.stack[top-1].low = blk.low
	}
}

// parenDipped lowers the open block's low-water mark after a ')'.
func (n *tsqlNestState) parenDipped(parens int) {
	if top := len(n.stack) - 1; top >= 0 && parens < n.stack[top].low {
		n.stack[top].low = parens
	}
}
