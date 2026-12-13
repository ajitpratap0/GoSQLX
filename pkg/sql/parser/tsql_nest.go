// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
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
}

// tsqlOpenBlock is a block opened inside the body being scanned.
type tsqlOpenBlock struct {
	begin int // token index of its BEGIN, or -1 for CASE
	low   int // lowest net parenthesis count seen since it opened
}

// maxPooledTSQLNest is the largest scratch capacity, in tokens, Reset keeps.
const maxPooledTSQLNest = 4 * maxPooledTokenBuf

func (n *tsqlNestState) reset() {
	n.active = false
	n.text = ""
	n.stack = n.stack[:0]
	if cap(n.offs) > 2*maxPooledTSQLNest || cap(n.closes) > maxPooledTSQLNest {
		n.offs, n.closes, n.stack = nil, nil, nil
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

// text returns the source text of tokens [start, end), the same as
// renderTokenRange, taken from the outermost block's rendering when it
// covers them.
func (p *Parser) tsqlText(start, end int) string {
	n := p.tsqlNest
	if n != nil && n.active && start >= n.base && end > start && 2*(end-n.base) <= len(n.offs) {
		return n.text[n.offs[2*(start-n.base)]:n.offs[2*(end-1-n.base)+1]]
	}
	return p.renderTokenRange(start, end)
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
