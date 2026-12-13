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

package cmdutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// This file holds the policies every command shares, so that the same input
// is treated the same way whichever command reads it.
//
// Input with no statements (empty, whitespace only or only comments):
//   - validate, parse, lint and format succeed with zero statements: there is
//     nothing wrong to report (empty, whitespace, comments, lone ";").
//   - analyze and optimize need a statement to work on and fail with
//     ErrNoStatements.
//
// Input files: a path is read only when internal/validate.ValidateInputFile
// accepts it (extension .sql, .txt or none, a regular file within the size
// limit). Directories and glob patterns expand to *.sql files.

// ErrNoStatements is returned by commands that need a statement to work on
// when the input is empty, whitespace or only comments.
var ErrNoStatements = errors.New("no SQL statements found (input is empty or contains only comments)")

// HasStatementTokens reports whether the input holds anything to parse
// besides the end-of-input marker and statement terminators. Empty,
// whitespace-only, comment-only and lone-';' input has no statements; every
// command treats it the same way.
//
// The tokenizer skips comments, so a MySQL/MariaDB executable comment
// (/*! ... */, /*M! ... */) is invisible in tokens even though the server
// runs its content. Input whose only tokens are terminators next to such a
// comment is not treated as empty: it goes to the parser, which rejects it as
// it always did, instead of being reported as valid unchecked text.
func HasStatementTokens(tokens []models.TokenWithSpan, comments []models.Comment) bool {
	sawTerminator := false
	for i := range tokens {
		switch tokens[i].Token.Type {
		case models.TokenTypeEOF:
		case models.TokenTypeSemicolon:
			sawTerminator = true
		default:
			return true
		}
	}
	if !sawTerminator {
		return false
	}
	for i := range comments {
		if t := comments[i].Text; strings.HasPrefix(t, "/*!") || strings.HasPrefix(t, "/*M!") {
			return true
		}
	}
	return false
}

// HasStatements reports whether sql holds any statement text. Text the
// tokenizer rejects counts as having statements: the command that parses it
// reports the real error.
func HasStatements(sql string) bool {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tokens, err := tkz.TokenizeString(sql)
	if err != nil {
		return true
	}
	return HasStatementTokens(tokens, tkz.Comments)
}

// CheckOutputFormat validates the global -f/--format value for a command that
// supports only the formats in allowed. An empty value and "auto" (the
// default) are always accepted. The match is case-insensitive.
func CheckOutputFormat(command, format string, allowed ...string) error {
	f := strings.ToLower(format)
	if f == "" || f == "auto" || slices.Contains(allowed, f) {
		return nil
	}
	return fmt.Errorf("%s does not support -f/--format %q (valid: auto, %s)", command, format, strings.Join(allowed, ", "))
}

// HasGlobMeta reports whether s contains a glob metacharacter.
func HasGlobMeta(s string) bool {
	return strings.ContainsAny(s, "*?[")
}

// ExpandSQLArgs expands command arguments to the files to process:
//
//   - an existing directory contributes its *.sql files (not recursively);
//   - a pattern with glob metacharacters (quoted so the shell leaves it alone)
//     contributes the regular files it matches;
//   - anything else, existing files, missing paths and inline SQL, is passed
//     through for the command to handle.
func ExpandSQLArgs(args []string) ([]string, error) {
	var expanded []string
	for _, arg := range args {
		stat, err := os.Stat(arg)
		switch {
		case err == nil && stat.IsDir():
			entries, err := os.ReadDir(arg)
			if err != nil {
				return nil, fmt.Errorf("failed to expand directory %s: %w", arg, err)
			}
			for _, e := range entries {
				if !e.IsDir() && strings.EqualFold(filepath.Ext(e.Name()), ".sql") {
					expanded = append(expanded, filepath.Join(arg, e.Name()))
				}
			}
		case err != nil && HasGlobMeta(arg) && !LooksLikeSQL(arg):
			matches, err := filepath.Glob(arg)
			if err != nil {
				return nil, fmt.Errorf("invalid pattern %q: %w", arg, err)
			}
			for _, m := range matches {
				if st, err := os.Stat(m); err == nil && !st.IsDir() {
					expanded = append(expanded, m)
				}
			}
		default:
			expanded = append(expanded, arg)
		}
	}
	return expanded, nil
}
