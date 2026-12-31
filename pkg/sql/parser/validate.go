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

// Validate() checks SQL syntax by tokenizing and parsing, then releasing the AST.
// See issue #274.
package parser

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/internal/parsehook"
	"github.com/ajitpratap0/GoSQLX/internal/stackgrow"
	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// Validate checks whether the given SQL string is syntactically valid. It
// tokenizes and parses the input, then releases the resulting AST.
func Validate(sql string) error {
	return validateSQL(sqlText{s: sql, isString: true})
}

// ValidateBytes is like Validate but accepts []byte to avoid a string copy.
// Empty or whitespace-only input is rejected as invalid SQL.
func ValidateBytes(input []byte) error {
	return validateSQL(sqlText{b: input})
}

func validateSQL(in sqlText) error {
	if in.blank() {
		return in.noStatementsError(nil)
	}

	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	tokens, err := in.tokenize(tkz)
	if err != nil {
		return validateTokenizeError(in, tkz, err, func(*Parser) {})
	}

	if len(tokens) == 0 {
		return in.noStatementsError(tokens)
	}

	p := GetParser()
	defer PutParser(p)

	astResult, parseErr := p.parseLent(tokens)
	if parseErr != nil {
		return parseErr
	}
	ast.ReleaseAST(astResult)
	return nil
}

// sqlText is SQL passed to a package-level entry point either as []byte or
// as a string. String entry points tokenize the caller's string in place
// instead of converting it to []byte and having the tokenizer copy it back.
type sqlText struct {
	b        []byte
	s        string
	isString bool
}

// blank reports whether the SQL is empty or only ASCII spaces, tabs, CRs and
// LFs (the trimBytes set).
func (in sqlText) blank() bool {
	if in.isString {
		return strings.Trim(in.s, " \t\n\r") == ""
	}
	return len(trimBytes(in.b)) == 0
}

// source returns the SQL as a string for error context.
func (in sqlText) source() string {
	if in.isString {
		return in.s
	}
	return string(in.b)
}

// tokenize tokenizes the SQL into tkz's scratch buffer. The tokens are valid
// only until tkz is reused or returned to the pool, so callers must hand
// them straight to a parse method (usually parseLent, which normalises them
// in place) and must never return them.
func (in sqlText) tokenize(tkz *tokenizer.Tokenizer) ([]models.TokenWithSpan, error) {
	if in.isString {
		return tokscratch.String(tkz, in.s)
	}
	return tokscratch.Bytes(tkz, in.b)
}

// wrapTokenizeError wraps a tokenizer error the way every package-level
// entry point reports it. The wrapper carries the position the tokenizer
// reported, so callers reading Location (the Go API, JSON output, LSP) get a
// real line and column instead of 0:0.
// loc is the position locationOf took from err.
func wrapTokenizeError(in sqlText, err error, loc models.Location) error {
	return goerrors.WrapError(
		goerrors.ErrCodeInvalidSyntax,
		"tokenization error: "+err.Error(),
		loc,
		in.source(),
		err,
	)
}

// locationOf returns the position carried by err (or by an error it wraps),
// or fallback when err has none.
func locationOf(err error, fallback models.Location) models.Location {
	// errors.As tests err itself first; the direct assertion gives the same
	// answer for the common unwrapped error without the heap-allocated target.
	if e, ok := err.(*goerrors.Error); ok {
		if e.Location.Line > 0 {
			return e.Location
		}
		return fallback
	}
	var e *goerrors.Error
	if errors.As(err, &e) && e.Location.Line > 0 {
		return e.Location
	}
	return fallback
}

// endLocation returns the 1-based position just past the last byte of the
// input. It is only used to position errors for input without statements.
func (in sqlText) endLocation() models.Location {
	src := in.source()
	line, lineStart := 1, 0
	for i := 0; i < len(src); i++ {
		if src[i] == '\n' {
			line++
			lineStart = i + 1
		}
	}
	return models.Location{Line: line, Column: len(src) - lineStart + 1}
}

// noStatementsError is the E2005 error for input that holds no statement. The
// position is the first token (a bare terminator) when there is one, else the
// end of the input.
func (in sqlText) noStatementsError(tokens []models.TokenWithSpan) error {
	loc, ok := firstTokenLocation(tokens)
	if !ok {
		loc = in.endLocation()
	}
	return goerrors.IncompleteStatementError(loc, in.source())
}

// offsetOf converts a 1-based line and byte column into a byte offset into
// the input, or -1 when the position is outside it.
func (in sqlText) offsetOf(loc models.Location) int {
	src := in.source()
	start := 0
	if strings.HasPrefix(src, "\xEF\xBB\xBF") {
		start = 3 // the tokenizer starts line 1 after a UTF-8 byte order mark
	}
	for line := 1; line < loc.Line; line++ {
		i := strings.IndexByte(src[start:], '\n')
		if i < 0 {
			return -1
		}
		start += i + 1
	}
	off := start + loc.Column - 1
	if loc.Column < 1 || off > len(src) {
		return -1
	}
	return off
}

// hasSemicolon reports whether the input contains a ';' byte. Without one the
// tokenizer cannot produce a statement terminator.
func (in sqlText) hasSemicolon() bool {
	if in.isString {
		return strings.IndexByte(in.s, ';') >= 0
	}
	return bytes.IndexByte(in.b, ';') >= 0
}

// prefix returns the input up to byte offset off.
func (in sqlText) prefix(off int) sqlText {
	if in.isString {
		return sqlText{s: in.s[:off], isString: true}
	}
	return sqlText{b: in.b[:off]}
}

// validateTokenizeError reports a lexical error found while parsing or
// validating a whole script (Parse* and Validate* agree). A script is checked in order, so a syntax error in a complete
// statement before the lexical error is reported instead: the statements
// before the bad token are tokenized and parsed, and the first syntax error
// among them wins. When they parse, the lexical error is reported as usual.
// configure applies the caller's dialect to the parser.
func validateTokenizeError(in sqlText, tkz *tokenizer.Tokenizer, tokErr error, configure func(*Parser)) error {
	loc := locationOf(tokErr, models.Location{})
	lexErr := wrapTokenizeError(in, tokErr, loc)
	if loc.Line == 0 {
		return lexErr
	}
	off := in.offsetOf(loc)
	if off <= 0 {
		return lexErr
	}
	pre := in.prefix(off)
	if !pre.hasSemicolon() {
		// No ';' before the lexical error, so no complete statement to check.
		return lexErr
	}
	tokens, err := pre.tokenize(tkz)
	if err != nil {
		return lexErr
	}
	// Only statements closed by a ';' are complete; the text after the last
	// ';' is cut off by the lexical error, so parsing it would only report
	// the truncation.
	last := -1
	for i := range tokens {
		if tokens[i].Token.Type == models.TokenTypeSemicolon {
			last = i
		}
	}
	if last <= 0 {
		return lexErr
	}
	semi := tokens[last].Start
	p := GetParser()
	defer PutParser(p)
	configure(p)
	astResult, parseErr := p.parseLent(tokens[:last+1])
	if parseErr == nil {
		ast.ReleaseAST(astResult)
		return lexErr
	}
	// A block left open by the cut reports its error after the last ';' (at
	// the end of the cut input); an error at or before the ';' belongs to a
	// complete statement, e.g. "SELECT 1 +;" fails at the ';' itself.
	at := locationOf(parseErr, models.Location{})
	if at.Line == 0 || at.Line > semi.Line || (at.Line == semi.Line && at.Column > semi.Column) {
		return lexErr
	}
	return parseErr
}

// trimBytes returns input with leading/trailing whitespace removed.
func trimBytes(b []byte) []byte {
	start, end := 0, len(b)
	for start < end && (b[start] == ' ' || b[start] == '\t' || b[start] == '\n' || b[start] == '\r') {
		start++
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\n' || b[end-1] == '\r') {
		end--
	}
	return b[start:end]
}

// validDialectList returns a human-readable comma-separated list of all valid
// dialect names for use in error messages.
func validDialectList() string {
	return strings.Join(keywords.DialectNames(), ", ")
}

// ParseBytes parses SQL from a []byte input without requiring a string conversion.
// This is especially useful when reading SQL from files via os.ReadFile.
// See issue #277.
func ParseBytes(input []byte) (*ast.AST, error) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	in := sqlText{b: input}
	tokens, err := in.tokenize(tkz)
	if err != nil {
		return nil, validateTokenizeError(in, tkz, err, func(*Parser) {})
	}

	if len(tokens) == 0 {
		return nil, in.noStatementsError(tokens)
	}

	p := GetParser()
	defer PutParser(p)

	return p.parseLent(tokens)
}

// ParseBytesWithTokens is like ParseBytes but also returns the preprocessed
// token slice ([]models.TokenWithSpan) for callers that need both.
func ParseBytesWithTokens(input []byte) (*ast.AST, []models.TokenWithSpan, error) {
	stackgrow.Reserve()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)

	tokens, err := tkz.Tokenize(input)
	if err != nil {
		return nil, nil, validateTokenizeError(sqlText{b: input}, tkz, err, func(*Parser) {})
	}

	if len(tokens) == 0 {
		return nil, nil, sqlText{b: input}.noStatementsError(tokens)
	}

	p := GetParser()
	defer PutParser(p)

	// Not p.preprocess: the slice is returned to the caller, so it must be a
	// fresh allocation rather than the pooled parser's reusable buffer.
	preprocessed := preprocessTokens(tokens)
	astResult, parseErr := p.parseTokens(preprocessed)
	if parseErr != nil {
		return nil, nil, parseErr
	}

	return astResult, preprocessed, nil
}

// ValidateWithDialect checks whether the given SQL string is syntactically valid
// using the specified SQL dialect for keyword recognition.
func ValidateWithDialect(sql string, dialect keywords.SQLDialect) error {
	return validateWithDialect(sqlText{s: sql, isString: true}, dialect)
}

// ValidateWithSyntax is ValidateWithDialect for SQL that also holds notations
// of the surrounding program, such as the parameters :id and %s (see
// models.HostSyntax).
func ValidateWithSyntax(sql string, dialect keywords.SQLDialect, host models.HostSyntax) error {
	return validateWithSyntax(sqlText{s: sql, isString: true}, dialect, host)
}

// ValidateBytesWithDialect is like ValidateWithDialect but accepts []byte.
func ValidateBytesWithDialect(input []byte, dialect keywords.SQLDialect) error {
	return validateWithDialect(sqlText{b: input}, dialect)
}

func validateWithDialect(in sqlText, dialect keywords.SQLDialect) error {
	return validateWithSyntax(in, dialect, 0)
}

func validateWithSyntax(in sqlText, dialect keywords.SQLDialect, host models.HostSyntax) error {
	if in.blank() {
		return in.noStatementsError(nil)
	}

	resolved, rerr := keywords.ResolveDialect(string(dialect))
	if rerr != nil {
		return goerrors.InvalidSyntaxError(
			fmt.Sprintf("unknown SQL dialect %q; valid dialects: %s", dialect, validDialectList()),
			models.Location{},
			"",
		)
	}
	dialect = resolved

	// Pooled tokenizer: PutTokenizer restores the default dialect, so the
	// configured dialect never leaks to a later pool user.
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(dialect)
	tkz.SetHostSyntax(host)

	tokens, err := in.tokenize(tkz)
	if err != nil {
		return validateTokenizeError(in, tkz, err, func(p *Parser) { p.ApplyOptions(WithDialect(string(dialect))) })
	}

	if len(tokens) == 0 {
		return in.noStatementsError(tokens)
	}

	// Pooled parser: PutParser -> Reset clears dialect, typed dialect,
	// capabilities and strict mode.
	p := GetParser()
	defer PutParser(p)
	p.ApplyOptions(WithDialect(string(dialect)))

	astResult, parseErr := p.parseLent(tokens)
	if parseErr != nil {
		return parseErr
	}
	ast.ReleaseAST(astResult)
	return nil
}

// ParseWithDialect parses SQL using the specified dialect for keyword recognition.
// This is a convenience function combining dialect-aware tokenization and parsing.
func ParseWithDialect(sql string, dialect keywords.SQLDialect) (*ast.AST, error) {
	return parseWithDialect(sqlText{s: sql, isString: true}, dialect, false)
}

// ParseWithDialectKeepingExecutableComments is ParseWithDialect except that
// MySQL and MariaDB executable comments (/*! .. */) stay ordinary comments
// instead of being parsed as the SQL they hold (see
// tokenizer.Tokenizer.KeepExecutableComments). It is for tools that rewrite
// SQL for another dialect and must not turn a version-conditional comment into
// plain statements.
func ParseWithDialectKeepingExecutableComments(sql string, dialect keywords.SQLDialect) (*ast.AST, error) {
	return parseWithDialect(sqlText{s: sql, isString: true}, dialect, true)
}

// ParseBytesWithDialect is like ParseWithDialect but accepts []byte.
func ParseBytesWithDialect(input []byte, dialect keywords.SQLDialect) (*ast.AST, error) {
	return parseWithDialect(sqlText{b: input}, dialect, false)
}

func init() {
	parsehook.ParseForRetarget = func(sql string, dialect, target keywords.SQLDialect) (*ast.AST, error) {
		return parseWithDialectFor(sqlText{s: sql, isString: true}, dialect, target, true)
	}
	parsehook.ParseTokensWithSource = func(tokens []models.TokenWithSpan, sql string, dialect keywords.SQLDialect) (*ast.AST, error) {
		resolved, err := keywords.ResolveDialect(string(dialect))
		if err != nil {
			return ParseWithDialect(sql, dialect)
		}
		return parseTokensWithSource(tokens, sqlText{s: sql, isString: true}, resolved, "", false)
	}
}

func parseWithDialect(in sqlText, dialect keywords.SQLDialect, keepExecComments bool) (*ast.AST, error) {
	return parseWithDialectFor(in, dialect, "", keepExecComments)
}

// parseWithDialectFor is parseWithDialect; target, when not empty, is the other
// dialect the tree is rendered for (internal/parsehook.ParseForRetarget).
func parseWithDialectFor(in sqlText, dialect, target keywords.SQLDialect, keepExecComments bool) (*ast.AST, error) {
	resolved, rerr := keywords.ResolveDialect(string(dialect))
	if rerr != nil {
		return nil, goerrors.InvalidSyntaxError(
			fmt.Sprintf("unknown SQL dialect %q; valid dialects: %s", dialect, validDialectList()),
			models.Location{},
			"",
		)
	}
	dialect = resolved

	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(dialect)
	tkz.KeepExecutableComments(keepExecComments)

	tokens, err := in.tokenize(tkz)
	if err != nil {
		return nil, validateTokenizeError(in, tkz, err, func(p *Parser) { p.ApplyOptions(WithDialect(string(dialect))) })
	}

	return parseTokensWithSource(tokens, in, dialect, target, true)
}

// parseTokensWithSource parses tokens, the tokenization of in by a tokenizer
// set to dialect (already resolved), with the source text in available to the
// Oracle execute-line check. tokens must stay valid until it returns. When
// lent is true the caller lends tokens to the parser (see parseLent) and must
// not read them afterwards.
func parseTokensWithSource(tokens []models.TokenWithSpan, in sqlText, dialect, target keywords.SQLDialect, lent bool) (*ast.AST, error) {
	if len(tokens) == 0 {
		return nil, in.noStatementsError(tokens)
	}

	// The returned AST does not alias parser or tokenizer pooled state, so it
	// is owned by the caller exactly as with the pooled default ParseBytes.
	p := GetParser()
	defer PutParser(p)
	p.ApplyOptions(WithDialect(string(dialect)))
	if target != "" {
		p.names, p.target = namesRetarget, namequote.EngineOf(target)
	}

	if lent {
		return p.parseLentWithSource(tokens, in)
	}
	return p.parseWithSource(tokens, in)
}
