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

package fingerprint

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// literalNormalizer is an AST visitor that replaces all non-placeholder literal
// values with "?". It mutates the AST in-place; callers must not reuse the AST
// after normalization.
type literalNormalizer struct{}

// Visit implements ast.Visitor. It replaces literal values with "?" by mutating
// each LiteralValue node encountered. Placeholder nodes ($1, ?, :name) are
// left untouched.
func (n *literalNormalizer) Visit(node ast.Node) (ast.Visitor, error) {
	if node == nil {
		return nil, nil
	}
	if sm, ok := node.(*ast.StaticMemberExpression); ok {
		// v1.17 read geography::Point(1, 2, 4326) as a CAST whose type text
		// keeps its arguments; keep that normal form so stored fingerprints of
		// such statements do not change.
		sm.AsCast = true
		return n, nil
	}
	if lit, ok := node.(*ast.LiteralValue); ok {
		// Skip existing parameter placeholders — they must be preserved.
		if strings.EqualFold(lit.Type, "placeholder") {
			return n, nil
		}
		// Replace the literal value with a bare "?" marker. Setting Type to ""
		// causes LiteralValue.SQL() to fall through to the default case which
		// returns fmt.Sprintf("%v", l.Value) == "?".
		lit.Value = "?"
		lit.Type = ""
	}
	return n, nil
}

func normalizeLegacy(sql string, dialect keywords.SQLDialect) (string, error) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	// Executable comments (/*! .. */) stay comments, and the token shapes stay
	// those of the releases that stored fingerprints (see LegacyLexing).
	tkz.KeepExecutableComments(true)
	tkz.LegacyLexing(true)

	if dialect != "" {
		tkz.SetDialect(dialect)
	}

	tokens, err := tokscratch.String(tkz, sql)
	if err != nil {
		return "", fmt.Errorf("fingerprint: tokenization failed: %w", err)
	}

	p := parser.GetParser()
	defer parser.PutParser(p)

	// Stored legacy fingerprints were computed from the pre-v1.19 trees; the
	// options keep their normal forms byte-identical: the old expression
	// shapes, and names marked with the rules they were stored with (the
	// formatter now keeps more quotes).
	p.ApplyOptions(parser.WithLegacyExpressionShapes(), parser.WithStableNameMarks())
	if dialect != "" {
		p.ApplyOptions(parser.WithDialect(string(dialect)))
	}

	astObj, err := p.ParseFromModelTokens(tokens)
	if err != nil {
		return "", fmt.Errorf("fingerprint: parsing failed: %w", err)
	}
	defer ast.ReleaseAST(astObj)

	// Walk the AST and replace all non-placeholder literals with "?". The
	// source spellings formatting keeps (x::t, LIMIT a, b, ...) are rendered
	// in the canonical forms the stored fingerprints were computed with.
	v := &literalNormalizer{}
	for _, stmt := range astObj.Statements {
		ast.ClearSourceSpellings(stmt)
		if err := ast.Walk(v, stmt); err != nil {
			return "", fmt.Errorf("fingerprint: AST walk failed: %w", err)
		}
	}

	// Format the mutated AST back to SQL using compact (single-line) style.
	opts := ast.CompactStyle()
	var parts []string
	for _, stmt := range astObj.Statements {
		if pr, ok := stmt.(*ast.PragmaStatement); ok {
			stmt = legacyPragma(pr)
		}
		formatted, err := formatter.FormatStatementChecked(stmt, opts)
		if err != nil {
			return "", fmt.Errorf("fingerprint: formatting failed: %w", err)
		}
		parts = append(parts, formatted)
	}

	return strings.Join(parts, "; "), nil
}

// legacyPragma returns a copy of p whose operands render the way v1.17 wrote
// them: a bare name or a plain decimal number verbatim, everything else
// (1e3, 0x10, quoted arguments such as 'customers') as in v1.17. Stored
// legacy fingerprints stay byte-identical although PragmaStatement.SQL now
// keeps quotes and writes more numeric forms verbatim.
func legacyPragma(p *ast.PragmaStatement) *ast.PragmaStatement {
	cp := *p
	cp.ArgQuoted = legacyPragmaQuoted(p.Arg)
	cp.ValueQuoted = legacyPragmaQuoted(p.Value)
	return &cp
}

// legacyPragmaQuoted reports whether v1.17 wrote the operand v as a string
// literal: v is not a bare name and not only digits and dots.
func legacyPragmaQuoted(v string) bool {
	if v == "" {
		return false
	}
	digitsDots := true
	for i := 0; i < len(v); i++ {
		if (v[i] < '0' || v[i] > '9') && v[i] != '.' {
			digitsDots = false
			break
		}
	}
	if digitsDots {
		return false
	}
	// Anything the current renderer writes verbatim, but v1.17 did not
	// treat as plain, was quoted by v1.17 (exponent, hex and signed numbers).
	probe := (&ast.PragmaStatement{Name: "x", Arg: v}).SQL()
	numeric := (v[0] >= '0' && v[0] <= '9') || v[0] == '+' || v[0] == '-'
	return numeric && probe == "PRAGMA x("+v+")"
}
