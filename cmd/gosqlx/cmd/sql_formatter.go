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

package cmd

import (
	"errors"
	"fmt"
	"strings"

	pkgformatter "github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// SQLFormatter renders a parsed AST as SQL text for the format command.
//
// It is a thin adapter over pkg/formatter: every statement is rendered with
// pkgformatter.FormatStatementChecked, so the CLI and the library share a single
// renderer and the CLI has no renderer of its own to fall out of sync (#599).
// Rendering gaps in pkg/formatter are caught, where detectable, by
// verifyFormattedSQL.
type SQLFormatter struct {
	style   ast.FormatOptions
	compact bool
}

// FormatterOptions configures the SQL formatter behavior.
type FormatterOptions struct {
	Indent      string // Indentation unit for readable output: "  " for 2 spaces, "\t" for a tab, etc.
	Compact     bool   // Single-line formatting
	UppercaseKw bool   // Uppercase SQL keywords (lowercase otherwise)
	// AlignColumns is retained for compatibility; it is ignored because the
	// layout now comes from pkg/formatter.
	AlignColumns bool
	Dialect      string // SQL dialect passed to pkg/formatter (empty for the default)
	// SourceDialect is the dialect the formatted tree was parsed in. When
	// it is Dialect, the SQL is formatted as written; otherwise it is
	// rewritten for Dialect.
	SourceDialect string
	// HostSyntax is the notation the SQL was tokenized with besides Dialect.
	HostSyntax models.HostSyntax
}

// NewSQLFormatter creates a formatter that renders through pkg/formatter with
// options mapped from opts.
func NewSQLFormatter(opts FormatterOptions) *SQLFormatter {
	style := ast.ReadableStyle()
	if opts.Compact {
		style = ast.CompactStyle()
	} else {
		indent := opts.Indent
		if indent == "" {
			indent = "  " // Default to 2 spaces
		}
		if strings.Contains(indent, "\t") {
			style.IndentStyle = ast.IndentTabs
			style.IndentWidth = strings.Count(indent, "\t")
		} else {
			style.IndentWidth = len(indent)
		}
	}
	if opts.UppercaseKw {
		style.KeywordCase = ast.KeywordUpper
	} else {
		style.KeywordCase = ast.KeywordLower
	}
	// Statement separators are added by Format; pkg/formatter's readable
	// semicolons would also be emitted inside subqueries.
	style.AddSemicolon = false
	style.Dialect = opts.Dialect
	style.SourceDialect = opts.SourceDialect
	style.HostSyntax = opts.HostSyntax
	return &SQLFormatter{style: style, compact: opts.Compact}
}

// Format renders every statement of astObj, separated by "; " in compact mode
// and ";\n\n" otherwise; a statement the source did not end with ";" gets
// none (ast.AST.IsUnterminated). No trailing semicolon is added, except after an
// Oracle PL/SQL unit, which needs it (see pkgformatter.RequiresTerminator).
func (f *SQLFormatter) Format(astObj *ast.AST) (string, error) {
	stmts, err := f.formatStatements(astObj)
	if err != nil {
		return "", err
	}
	layout := f.layout()
	layout.Terminated = pkgformatter.TerminatedStatements(astObj, f.style.Dialect)
	layout.Unterminated = astObj.UnterminatedMarks()
	return pkgformatter.JoinWithComments(stmts, nil, nil, layout)
}

// FormatWithComments is Format for input that had comments: tokens and
// comments are those of the source text, and the comments are put back around
// the statements they belonged to (see pkgformatter.JoinWithComments).
func (f *SQLFormatter) FormatWithComments(astObj *ast.AST, tokens []models.TokenWithSpan, comments []models.Comment) (string, error) {
	return f.FormatSource(astObj, "", tokens, comments)
}

// FormatSource is FormatWithComments with the source text the tokens were
// read from. With it, readable output keeps the line layout of statements
// kept as written (procedure, trigger and PL/SQL bodies), also without
// comments, and a statement that holds a MySQL/MariaDB executable comment is
// written exactly as in source (see pkgformatter.CommentLayout.Source).
func (f *SQLFormatter) FormatSource(astObj *ast.AST, source string, tokens []models.TokenWithSpan, comments []models.Comment) (string, error) {
	stmts, err := f.formatStatements(astObj)
	if err != nil {
		return "", err
	}
	layout := f.layout()
	layout.Source = source
	layout.Batches = pkgformatter.BatchPositions(astObj)
	layout.Starts = pkgformatter.StatementPositions(astObj)
	layout.Verbatim = pkgformatter.VerbatimStatements(astObj)
	layout.Terminated = pkgformatter.TerminatedStatements(astObj, f.style.Dialect)
	layout.Unterminated = astObj.UnterminatedMarks()
	return pkgformatter.JoinWithComments(stmts, tokens, comments, layout)
}

func (f *SQLFormatter) formatStatements(astObj *ast.AST) ([]string, error) {
	if astObj == nil {
		return nil, errors.New("cannot format a nil AST")
	}
	stmts := make([]string, len(astObj.Statements))
	for i, stmt := range astObj.Statements {
		formatted, err := pkgformatter.FormatStatementChecked(stmt, f.style)
		if err != nil {
			return nil, fmt.Errorf("cannot format statement %d: %w", i+1, err)
		}
		stmts[i] = formatted
	}
	return stmts, nil
}

func (f *SQLFormatter) layout() pkgformatter.CommentLayout {
	if f.compact {
		return pkgformatter.CommentLayout{Terminator: ";", Gap: " ", Dialect: f.style.Dialect, HostSyntax: f.style.HostSyntax}
	}
	return pkgformatter.CommentLayout{Terminator: ";", Gap: "\n\n", Dialect: f.style.Dialect, HostSyntax: f.style.HostSyntax, VerbatimLines: true}
}
