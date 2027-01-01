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

package style

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/internal/fix"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// CommaStyle represents the preferred comma placement style in multi-line lists.
type CommaStyle string

const (
	// CommaTrailing places commas at the end of lines (traditional style).
	// Example:
	//   SELECT
	//       column1,
	//       column2,
	//       column3
	//   FROM table
	CommaTrailing CommaStyle = "trailing"

	// CommaLeading places commas at the start of lines (modern style).
	// Example:
	//   SELECT
	//       column1
	//       , column2
	//       , column3
	//   FROM table
	CommaLeading CommaStyle = "leading"
)

// CommaPlacementRule (L008) enforces consistent comma placement style.
//
// Inconsistent comma placement reduces readability and makes it harder to scan
// column lists or value lists. This rule detects commas that don't match the
// configured placement style.
//
// Rule ID: L008
// Severity: Info
//
// Example violation (CommaTrailing style):
//
//	SELECT
//	    user_id
//	    , username     <- Leading comma (violation)
//	    , email
//	FROM users
//
// Expected output:
//
//	SELECT
//	    user_id,       <- Trailing comma
//	    username,
//	    email
//	FROM users
//
// The rule checks commas in SELECT columns, INSERT value lists, and other
// comma-separated contexts.
type CommaPlacementRule struct {
	linter.BaseRule
	dialect        keywords.SQLDialect
	host           models.HostSyntax
	preferredStyle CommaStyle
}

// NewCommaPlacementRule creates a new L008 rule instance.
//
// Parameters:
//   - preferredStyle: CommaTrailing or CommaLeading (defaults to CommaTrailing if empty)
//
// Returns a configured CommaPlacementRule ready for use with the linter.
func NewCommaPlacementRule(preferredStyle CommaStyle) *CommaPlacementRule {
	if preferredStyle == "" {
		preferredStyle = CommaTrailing // Default to trailing commas
	}
	return &CommaPlacementRule{
		BaseRule: linter.NewBaseRule(
			"L008",
			"Comma Placement",
			"Commas should be placed consistently (trailing or leading)",
			linter.SeverityInfo,
			true,
		),
		preferredStyle: preferredStyle,
	}
}

// WithDialect selects the tokenizer used by Fix.
func (r *CommaPlacementRule) WithDialect(d keywords.SQLDialect) linter.Rule {
	c := *r
	c.dialect = d
	return &c
}

// WithHostSyntax implements linter.HostSyntaxAware, so Fix reads what Check does.
func (r *CommaPlacementRule) WithHostSyntax(host models.HostSyntax) linter.Rule {
	c := *r
	c.host = host
	return &c
}

// Check looks only at comma tokens, including those beside comments.
func (r *CommaPlacementRule) Check(ctx *linter.Context) ([]linter.Violation, error) {
	if ctx.Tokens != nil {
		return r.checkTokens(ctx, nil), nil
	}
	// A caller may supply just the source.
	if !strings.Contains(ctx.SQL, ",") || len(ctx.Lines) < 2 {
		return nil, nil
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if r.dialect != "" && r.dialect != keywords.DialectUnknown {
		tkz.SetDialect(r.dialect)
	}
	tkz.SetHostSyntax(r.host)
	tokens, err := tokscratch.String(tkz, ctx.SQL)
	if err != nil {
		return nil, nil
	}
	return r.checkTokens(&linter.Context{SQL: ctx.SQL, Lines: ctx.Lines, Tokens: tokens}, nil), nil
}

func (r *CommaPlacementRule) checkTokens(ctx *linter.Context, edits *fix.Edits) []linter.Violation {
	var vs []linter.Violation
	ts := ctx.Tokens
	for i := 1; i+1 < len(ts); i++ {
		comma := &ts[i]
		if comma.Token.Type != models.TokenTypeComma {
			continue
		}
		prev, next := &ts[i-1], &ts[i+1]
		pos := comma.Start
		line := ctx.GetLine(pos.Line)
		if pos.Column < 1 || pos.Column > len(line) || line[pos.Column-1] != ',' || next.Token.Type == models.TokenTypeEOF {
			continue
		}
		var message, suggestion, insert string
		var dest models.Location
		remove := 1
		switch r.preferredStyle {
		case CommaTrailing:
			if prev.End.Line >= pos.Line || strings.TrimSpace(line[:pos.Column-1]) != "" || strings.TrimSpace(line[pos.Column:]) == "" {
				continue
			}
			dest, insert = prev.End, ","
			remove += leadingWhitespaceBytes(line[pos.Column:])
			message = "Leading comma found, but trailing comma style is preferred"
			suggestion = "Move comma to end of previous line"
		case CommaLeading:
			if prev.End.Line != pos.Line || next.Start.Line <= pos.Line || (next.Token.Type.IsKeyword() && isNewClause(next.Token.Value)) {
				continue
			}
			dest, insert = next.Start, ", "
			message = "Trailing comma found, but leading comma style is preferred"
			suggestion = "Move comma to start of next line"
		default:
			continue
		}
		if edits.Wants(pos) {
			start, at := edits.Offset(pos), edits.Offset(dest)
			edits.Replace(start, start+remove, "")
			edits.Replace(at, at, insert)
		}
		vs = append(vs, linter.Violation{
			Rule: r.ID(), RuleName: r.Name(), Severity: r.Severity(),
			Message: message, Location: pos, Line: line, Suggestion: suggestion, CanAutoFix: true,
		})
	}
	return vs
}

// isNewClause checks if a line starts with a SQL clause keyword.
//
// Tests whether the line begins with keywords like SELECT, FROM, WHERE, JOIN, etc.
// that indicate the start of a new SQL clause rather than a continuation of a
// comma-separated list.
//
// Returns true if the line starts with a clause keyword, false otherwise.
func isNewClause(line string) bool {
	line = strings.TrimSpace(line)
	if i := strings.IndexAny(line, " \t\r\n"); i >= 0 {
		line = line[:i]
	}
	clauses := []string{"SELECT", "FROM", "WHERE", "AND", "OR", "JOIN", "LEFT", "RIGHT",
		"INNER", "OUTER", "CROSS", "ON", "ORDER", "GROUP", "HAVING", "LIMIT", "OFFSET",
		"UNION", "EXCEPT", "INTERSECT", "VALUES", "SET", "RETURNING"}

	for _, clause := range clauses {
		if strings.EqualFold(line, clause) {
			return true
		}
	}
	return false
}

// Fix moves each selected comma across the intervening whitespace and comments.
func (r *CommaPlacementRule) Fix(content string, violations []linter.Violation) (string, error) {
	return fix.Apply(r, r.dialect, r.host, content, violations, r.checkTokens)
}

// ParamNames implements linter.Configurable.
func (r *CommaPlacementRule) ParamNames() []string { return []string{"style"} }

// WithParams implements linter.Configurable.
func (r *CommaPlacementRule) WithParams(params map[string]any) (linter.Rule, error) {
	c := *r
	if err := linter.EnumParam(params, "style", &c.preferredStyle, CommaTrailing, CommaLeading); err != nil {
		return nil, err
	}
	return &c, nil
}
