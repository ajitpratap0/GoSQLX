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

package parser

import (
	"context"
	"fmt"

	"github.com/ajitpratap0/GoSQLX/internal/scratchparse"
	"github.com/ajitpratap0/GoSQLX/internal/tokclass"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func init() {
	scratchparse.Register(
		func(pv any, tokens []models.TokenWithSpan) (*ast.AST, error) {
			p, err := lentParser(pv)
			if err != nil {
				return nil, err
			}
			return p.parseLent(tokens)
		},
		func(ctx context.Context, pv any, tokens []models.TokenWithSpan) (*ast.AST, error) {
			p, err := lentParser(pv)
			if err != nil {
				return nil, err
			}
			return p.parseLentContext(ctx, tokens)
		},
	)
}

func lentParser(pv any) (*Parser, error) {
	p, ok := pv.(*Parser)
	if !ok || p == nil {
		return nil, fmt.Errorf("scratchparse: want a non-nil *parser.Parser, got %T", pv)
	}
	return p, nil
}

// maxLentCompounds is how many compound tokens (INNER JOIN, GROUP BY, ...)
// prepareLent expands in place. A stream with more is preprocessed into
// tokenBuf instead; the limit keeps the positions on the stack.
const maxLentCompounds = 16

// parseLent is ParseFromModelTokens for a token slice the caller lends to the
// parser: the tokenizer scratch of an internal/tokscratch call that the
// caller does not otherwise read again (see internal/scratchparse). Instead of copying every token into tokenBuf,
// the parser normalises the slice in place and expands compound tokens into
// its spare capacity (zeroing that capacity again before it returns), so the
// slice's contents are unspecified after the call. The result, errors
// included, is that of ParseFromModelTokens on the same tokens.
func (p *Parser) parseLent(tokens []models.TokenWithSpan) (*ast.AST, error) {
	return p.parseLentText(tokens, "")
}

// parseLentText is parseLent with the source text of the tokens, which only
// Oracle needs, to recognise execute lines (see markOracleExecuteLines).
func (p *Parser) parseLentText(tokens []models.TokenWithSpan, source string) (*ast.AST, error) {
	ready, inPlace := p.prepareLent(tokens)
	if p.DialectTyped() == dialect.Oracle {
		markOracleExecuteLines(ready, source)
	}
	p.lent = inPlace
	tree, err := p.parseTokens(ready)
	p.lent = false
	if inPlace {
		clear(ready[len(tokens):])
	}
	return tree, err
}

// parseLentWithSource is parseWithSource for lent tokens.
func (p *Parser) parseLentWithSource(tokens []models.TokenWithSpan, in sqlText) (*ast.AST, error) {
	if p.DialectTyped() == dialect.Oracle {
		return p.parseLentText(tokens, in.source())
	}
	return p.parseLent(tokens)
}

// parseLentContext is parseLent for ParseContextFromModelTokens.
func (p *Parser) parseLentContext(ctx context.Context, tokens []models.TokenWithSpan) (*ast.AST, error) {
	ready, inPlace := p.prepareLent(tokens)
	if p.DialectTyped() == dialect.Oracle {
		markOracleExecuteLines(ready, "")
	}
	p.lent = inPlace
	tree, err := p.parseContextTokens(ctx, ready)
	p.lent = false
	if inPlace {
		clear(ready[len(tokens):])
	}
	return tree, err
}

// prepareLent returns the parser-ready form of tokens, the stream
// preprocessTokensInto would produce. When inPlace is true it was built in
// tokens' own backing array: non-compound tokens normalised where they are
// and each compound token expanded into its parts, the tokens after it
// shifted right into the spare capacity. ready[len(tokens):] is the spare
// capacity it used.
//
// Expanding in place needs at most maxLentCompounds compounds and enough
// capacity for the expansion. When either runs out, the tokens normalised so
// far are copied, with the rest of the stream preprocessed, into tokenBuf
// (inPlace false). They are not normalised a second time: NormalizeInPlace is
// not idempotent (an aggregate keyword becomes an identifier, which may then
// remap to a keyword type).
func (p *Parser) prepareLent(tokens []models.TokenWithSpan) (ready []models.TokenWithSpan, inPlace bool) {
	var at [maxLentCompounds]struct{ pos, parts int }
	compounds, size := 0, len(tokens)
	for i := range tokens {
		t := &tokens[i]
		if t.Token.Type == models.TokenTypeIdentifier {
			tokclass.NormalizeInPlace(t) // never a compound
			continue
		}
		if !tokclass.Gate(t.Token.Type) {
			continue
		}
		parts := tokclass.CompoundParts(t)
		if parts == nil {
			tokclass.NormalizeInPlace(t)
			continue
		}
		size += len(parts) - 1
		if compounds == len(at) || size > cap(tokens) {
			return p.preprocessLentRest(tokens, at[:compounds], i), false
		}
		at[compounds].pos, at[compounds].parts = i, len(parts)
		compounds++
	}
	if compounds == 0 {
		return tokens, true
	}
	// Back to front: move the tokens after each compound to their final
	// place, then write the compound's parts just before them. Every write
	// lands at or after the compound being expanded, so nothing is
	// overwritten before it has been moved.
	ready = tokens[:size]
	w, end := size, len(tokens)
	for k := compounds - 1; k >= 0; k-- {
		c := at[k]
		w -= end - (c.pos + 1)
		copy(ready[w:], ready[c.pos+1:end])
		compound := ready[c.pos]
		w -= c.parts
		// AppendCompound writes exactly c.parts tokens; ready[w:w] has the
		// capacity for them, so it appends in place without allocating.
		tokclass.AppendCompound(ready[w:w], &compound)
		end = c.pos
	}
	return ready, true
}

// preprocessLentRest is the fallback of prepareLent when it stops at index
// stop: tokens[:stop] are already normalised except the compounds at the
// sorted positions at, and tokens[stop:] are untouched. It writes the
// parser-ready stream into tokenBuf, as p.preprocess does, and returns it.
func (p *Parser) preprocessLentRest(tokens []models.TokenWithSpan, at []struct{ pos, parts int }, stop int) []models.TokenWithSpan {
	clear(p.tokenBuf) // keep tokenBuf[len:cap] zeroed
	dst := p.tokenBuf[:0]
	if need := len(tokens) + 4; cap(dst) < need {
		dst = make([]models.TokenWithSpan, 0, need)
	}
	k := 0
	for i := range tokens[:stop] {
		if k < len(at) && at[k].pos == i {
			dst, _ = tokclass.AppendCompound(dst, &tokens[i])
			k++
			continue
		}
		dst = append(dst, tokens[i])
	}
	// The rare fallback uses the per-token form of the preprocess loop
	// (TestPreprocessFastPath_* check the two agree).
	for i := range tokens[stop:] {
		dst = tokclass.AppendReady(dst, &tokens[stop+i])
	}
	p.tokenBuf = dst
	return p.tokenBuf
}
