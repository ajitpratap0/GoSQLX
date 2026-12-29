// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// The comments of the source are put back once the output without them is
// complete and has passed every check, so a comment can neither change the
// translation nor be taken for a part of it. formatter.JoinASTWithComments
// places them: next to the token they were written against where the output
// still has it, and otherwise in front of their statement.
//
// In another dialect every comment is only text. An optimizer hint and a
// MySQL executable comment address the source engine, so they are kept as
// readable comments the target does not act on (adaptComment). In the same
// dialect they are kept as they are, at their place, as gosqlx.Format does.

// mayHaveComment reports whether sql can hold a comment in dialect. It may
// report one that is really part of a string.
func mayHaveComment(sql string, dialect keywords.SQLDialect) bool {
	return strings.Contains(sql, "--") || strings.Contains(sql, "/*") ||
		(hashStartsComment(dialect) && strings.IndexByte(sql, '#') >= 0)
}

// hashStartsComment reports whether # starts a line comment in d.
func hashStartsComment(d keywords.SQLDialect) bool {
	return mysqlFamily(d) || d == keywords.DialectBigQuery
}

// nestsComments reports whether block comments nest in d, so that every /*
// inside one needs its own */.
func nestsComments(d keywords.SQLDialect) bool {
	return d == keywords.DialectPostgreSQL || d == keywords.DialectSQLServer
}

// withComments returns out, the finished translation of tree, with the
// comments of sql. style is the one out was written with.
func withComments(tree *ast.AST, sql, out string, from, to keywords.SQLDialect, style ast.FormatOptions, params *paramStage) (string, error) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(from)
	tkz.KeepExecutableComments(true)
	tokens, err := tokscratch.String(tkz, sql)
	if err != nil {
		return "", err // the parser accepted the same text
	}
	if len(tkz.Comments) == 0 {
		return out, nil
	}
	comments := slices.Clone(tkz.Comments)
	layout := formatter.CommentLayout{Dialect: string(to), Terminator: ";", Gap: "\n"}
	if from == to {
		layout.Source = sql
	} else {
		for i := range comments {
			comments[i].Text = adaptComment(comments[i], from, to)
		}
		// A statement kept as written must not be rebuilt from its source
		// tokens: its names and parameters may be translated.
		layout.Verbatim = make([]bool, len(tree.Statements))
	}

	parts := make([]string, len(tree.Statements))
	for i, stmt := range tree.Statements {
		part, err := formatter.FormatStatementChecked(stmt, style)
		if err != nil {
			return "", err
		}
		part = formatter.RestoreUnicodeIdentifiers(tree, i, part, style.Dialect)
		parts[i] = formatter.EnsureStatementTerminator(stmt, part, false)
	}
	place := func() (string, error) {
		joined, err := formatter.JoinASTWithComments(tree, parts, tokens, comments, layout)
		if err == nil && params != nil {
			joined, err = params.finish(joined)
		}
		return joined, err
	}
	joined, err := place()
	if from == to {
		return joined, err
	}
	if err == nil && sameTokens(joined, out, to) {
		return joined, nil
	}
	if tree.HasUnterminated() {
		// The output has the ";" the T-SQL source left out between statements
		// when one of them had to be rewritten for the target.
		tree.ClearUnterminated()
		if joined, err = place(); err == nil && sameTokens(joined, out, to) {
			return joined, nil
		}
	}
	// The comments could not be placed without changing the statements, so
	// they go in front of the output, which stays as it was checked.
	var b strings.Builder
	for _, c := range comments {
		b.WriteString(c.Text)
		b.WriteByte('\n')
	}
	b.WriteString(out)
	if joined = b.String(); !sameTokens(joined, out, to) {
		return "", fmt.Errorf("%w in %s", formatter.ErrUnplaceableComment, to)
	}
	return joined, nil
}

// adaptComment returns the text of c, a comment of a from source, as a
// comment of the dialect to that holds the same words and that no engine
// acts on.
func adaptComment(c models.Comment, from, to keywords.SQLDialect) string {
	if c.Style == models.LineComment {
		// Some engines end a line at a lone carriage return.
		text := strings.ReplaceAll(strings.TrimRight(c.Text, "\r"), "\r", " ")
		body, hash := strings.CutPrefix(text, "#")
		if hash && hashStartsComment(to) {
			return text
		}
		if !hash {
			body = strings.TrimPrefix(text, "--")
		}
		// MySQL and MariaDB read "--x" as two minus signs, Oracle "--+" as
		// an optimizer hint.
		if body != "" && body[0] != ' ' && body[0] != '\t' && (hash || mysqlFamily(to) || body[0] == '+') {
			body = " " + body
		}
		return "--" + body
	}
	body := strings.TrimSuffix(strings.TrimPrefix(c.Text, "/*"), "*/")
	if !nestsComments(from) || !nestsComments(to) {
		body = strings.ReplaceAll(body, "/*", "/ *")
		body = strings.ReplaceAll(body, "*/", "* /")
	}
	// /*+ is an optimizer hint; /*! and /*M! are run by MySQL and MariaDB.
	if strings.HasPrefix(body, "+") || strings.HasPrefix(body, "!") || strings.HasPrefix(body, "M!") {
		body = " " + body
	}
	if strings.HasSuffix(body, "/") {
		body += " " // "/*/" would open a nested comment
	}
	return "/*" + body + "*/"
}

// sameTokens reports whether a and b hold the same tokens in dialect d, that
// is, whether they differ in comments and white space only.
func sameTokens(a, b string, d keywords.SQLDialect) bool {
	ta, tb := tokenizer.GetTokenizer(), tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(ta)
	defer tokenizer.PutTokenizer(tb)
	ta.SetDialect(d)
	tb.SetDialect(d)
	x, err := tokscratch.String(ta, a)
	if err != nil {
		return false
	}
	y, err := tokscratch.String(tb, b)
	if err != nil {
		return false
	}
	return slices.EqualFunc(x, y, func(p, q models.TokenWithSpan) bool {
		return p.Token.Type == q.Token.Type && p.Token.Value == q.Token.Value
	})
}
