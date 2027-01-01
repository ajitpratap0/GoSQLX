// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package execmask lets the formatters accept MySQL/MariaDB scripts whose
// statements only parse with their executable comments (/*! .. */,
// /*M! .. */) run as SQL, as the servers run them:
//
//	INSERT INTO t /*!VALUES (1)*/;
//	CREATE /*!50001 ALGORITHM=UNDEFINED */ /*!50001 VIEW v AS SELECT 1 */;
//
// The formatters keep executable comments as comments, so such a statement
// does not parse for them. Mask replaces every statement that holds an
// executable comment with a placeholder that is itself an executable comment:
// the formatters write a statement that is only an executable comment exactly
// as in the source, so the placeholder comes back unchanged and Restore puts
// the statement's source text in its place. Statements with an executable
// comment are written as in the source in any case (#1049), so the result is
// what formatting would give if the statements parsed.
package execmask

import (
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// Masked is a script with its executable-comment statements replaced by
// placeholders.
type Masked struct {
	// SQL is the script with the placeholders.
	SQL          string
	placeholders []string
	originals    []string
}

// Restore puts the statements back into out, the formatted Masked.SQL. It
// reports false when out does not hold every placeholder exactly once.
func (m *Masked) Restore(out string) (string, bool) {
	for i, ph := range m.placeholders {
		if strings.Count(out, ph) != 1 {
			return "", false
		}
		out = strings.Replace(out, ph, m.originals[i], 1)
	}
	return out, true
}

// Mask returns sql with every statement that holds an executable comment
// replaced by a placeholder, or false when dialect is not MySQL or MariaDB,
// sql has no executable comment, or sql does not parse with its executable
// comments run as SQL. Callers use it only after sql failed to parse with the
// executable comments kept as comments.
func Mask(sql string, dialect keywords.SQLDialect, host models.HostSyntax) (*Masked, bool) {
	if (dialect != keywords.DialectMySQL && dialect != keywords.DialectMariaDB) ||
		(!strings.Contains(sql, "/*!") && !strings.Contains(sql, "/*M!")) {
		return nil, false
	}
	execs := executableComments(sql, dialect, host)
	if len(execs) == 0 {
		return nil, false
	}
	spans, ok := statementSpans(sql, dialect, host, execs)
	if !ok || len(spans) == 0 {
		return nil, false
	}
	prefix := "/*!GOSQLX_EXEC_"
	for strings.Contains(sql, prefix) {
		prefix += "X"
	}
	m := &Masked{}
	var sb strings.Builder
	at := 0
	for i, sp := range spans {
		ph := prefix + strconv.Itoa(i) + "*/"
		sb.WriteString(sql[at:sp[0]])
		sb.WriteString(ph)
		m.placeholders = append(m.placeholders, ph)
		m.originals = append(m.originals, sql[sp[0]:sp[1]])
		at = sp[1]
	}
	sb.WriteString(sql[at:])
	m.SQL = sb.String()
	return m, true
}

// executableComments returns the executable comments of sql as the
// formatters see them (comments, executable ones kept).
func executableComments(sql string, dialect keywords.SQLDialect, host models.HostSyntax) []models.Comment {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	tkz.SetDialect(dialect)
	tkz.SetHostSyntax(host)
	if _, err := tkz.TokenizeString(sql); err != nil {
		return nil
	}
	var out []models.Comment
	for _, c := range tkz.Comments {
		if strings.HasPrefix(c.Text, "/*!") || strings.HasPrefix(c.Text, "/*M!") {
			out = append(out, c)
		}
	}
	return out
}

// statementSpans parses sql with executable comments run as SQL and returns,
// in source order, the byte ranges of the statements that overlap an
// executable comment: from the first of the statement's tokens and comments
// to the last, without the ';' that ends it.
func statementSpans(sql string, dialect keywords.SQLDialect, host models.HostSyntax, execs []models.Comment) ([][2]int, bool) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(dialect)
	tkz.SetHostSyntax(host)
	tokens, err := tkz.TokenizeString(sql)
	if err != nil {
		return nil, false
	}
	p := parser.GetParser()
	defer parser.PutParser(p)
	p.ApplyOptions(parser.WithDialect(string(dialect)))
	tree, err := p.ParseFromModelTokens(tokens)
	if err != nil {
		return nil, false
	}
	defer ast.ReleaseAST(tree)
	if len(tree.StatementStarts) != len(tree.Statements) || len(tree.StatementEnds) != len(tree.Statements) {
		return nil, false
	}
	off := offsets(sql)
	var spans [][2]int
	k, c := 0, 0
	for i := range tree.Statements {
		start, end := tree.StatementStarts[i], tree.StatementEnds[i]
		// The statement's last token before its ';'.
		for k < len(tokens) && before(tokens[k].Start, start) {
			k++
		}
		last := models.Location{}
		for ; k < len(tokens) && before(tokens[k].Start, end); k++ {
			if tokens[k].Token.Type != models.TokenTypeSemicolon && tokens[k].Token.Type != models.TokenTypeEOF {
				last = tokens[k].End
			}
		}
		if last.Line == 0 {
			continue
		}
		from, to := start, last
		held := false
		for c < len(execs) && before(execs[c].Start, to) {
			if !before(execs[c].End, from) && execs[c].End != from {
				held = true
				if before(execs[c].Start, from) {
					from = execs[c].Start
				}
				if before(to, execs[c].End) {
					to = execs[c].End
				}
			}
			c++
		}
		if !held {
			continue
		}
		a, b := off(from), off(to)
		if a < 0 || b < a || (len(spans) > 0 && a < spans[len(spans)-1][1]) {
			return nil, false
		}
		spans = append(spans, [2]int{a, b})
	}
	return spans, true
}

// offsets returns a function mapping a location of sql to its byte offset,
// or -1 when it lies outside sql.
func offsets(sql string) func(models.Location) int {
	lineStart := []int{0}
	for i := 0; i < len(sql); i++ {
		if sql[i] == '\n' {
			lineStart = append(lineStart, i+1)
		}
	}
	return func(loc models.Location) int {
		if loc.Line < 1 || loc.Line > len(lineStart) || loc.Column < 1 {
			return -1
		}
		if o := lineStart[loc.Line-1] + loc.Column - 1; o <= len(sql) {
			return o
		}
		return -1
	}
}

// before reports whether a is strictly earlier than b.
func before(a, b models.Location) bool {
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	return a.Column < b.Column
}
