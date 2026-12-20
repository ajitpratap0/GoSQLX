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

// Package scratchparse lets GoSQLX's own tokenize-then-parse entry points
// hand the tokens of an internal/tokscratch call to the parser on loan, so
// the parser normalises them in place instead of copying them, without adding
// that contract to the public parser API.
//
// Package parser registers the implementation in its init. Every function
// here takes the *parser.Parser as p (typed any only to avoid an import
// cycle) and returns the same AST and errors as the matching public method
// (ParseFromModelTokens, ParseContextFromModelTokens). The difference is that
// tokens is lent to the parser: it may normalise the slice in place and use
// its spare capacity (zeroing that capacity again before it returns), so the
// slice is invalid after the call. Callers may still read the token types for
// the empty-input check (internal/emptyinput.HasStatementTokens gives the
// same answer before and after), but must not read the tokens otherwise.
// Only a slice nobody else reads, such as a tokscratch result, may be lent.
//
// This package imports pkg/sql/ast, so it cannot live in internal/tokscratch
// without making the tokenizer depend on the AST.
package scratchparse

import (
	"context"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// ParseFunc is the registered ParseFromModelTokens implementation.
type ParseFunc func(p any, tokens []models.TokenWithSpan) (*ast.AST, error)

// ParseContextFunc is the registered ParseContextFromModelTokens
// implementation.
type ParseContextFunc func(ctx context.Context, p any, tokens []models.TokenWithSpan) (*ast.AST, error)

var (
	parseImpl        ParseFunc
	parseContextImpl ParseContextFunc
)

// Register installs the implementation. It is called once by package
// parser's init and must not be called by anyone else.
func Register(parse ParseFunc, parseContext ParseContextFunc) {
	parseImpl, parseContextImpl = parse, parseContext
}

func requireImplementation() {
	if parseImpl == nil || parseContextImpl == nil {
		panic("scratchparse: parser not linked")
	}
}

// Parse is p.ParseFromModelTokens(tokens) with tokens lent to p.
func Parse(p any, tokens []models.TokenWithSpan) (*ast.AST, error) {
	requireImplementation()
	return parseImpl(p, tokens)
}

// ParseContext is p.ParseContextFromModelTokens(ctx, tokens) with tokens
// lent to p.
func ParseContext(ctx context.Context, p any, tokens []models.TokenWithSpan) (*ast.AST, error) {
	requireImplementation()
	return parseContextImpl(ctx, p, tokens)
}
