// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// RequiresTerminator reports whether stmt, formatted for dialect, must end
// with ";" even when it is the last statement, or the last one before a SQL
// Server GO line or an Oracle "/" execute line, and no terminator is asked
// for (ast.FormatOptions.AddSemicolon off).
//
// That is the case for:
//
//   - an Oracle PL/SQL unit: an anonymous block (BEGIN or DECLARE) and
//     CREATE [OR REPLACE] PROCEDURE, FUNCTION, PACKAGE [BODY], TRIGGER and
//     TYPE [BODY]. The ";" after its final END (or after a call
//     specification) belongs to the unit: Oracle compiles a unit sent
//     without it with PLS-00103, so dropping it would change valid input
//     into invalid output. A CREATE TYPE specification compiles either way
//     and keeps it too.
//   - a SQL Server MERGE statement: SQL Server rejects a MERGE that is not
//     terminated by ";" (error 10713), also at the end of a batch. That
//     holds as well for a statement kept as written (UtilityStatement) that
//     ends with a MERGE, such as IF/ELSE or WHILE with a MERGE body, or a
//     CREATE PROCEDURE whose body ends with one without BEGIN ... END.
//
// The decision uses the statement's AST kind, not its text. Other statements
// and dialects return false: MySQL, MariaDB, PostgreSQL and Snowflake accept
// every statement without a final ";", and so does SQL Server for every
// statement but MERGE, so the formatter's usual rule (no ";" after the last
// statement) holds for them.
func RequiresTerminator(stmt ast.Statement, dialect string) bool {
	switch s := stmt.(type) {
	case *ast.UtilityStatement:
		if s == nil {
			return false
		}
		if isSQLServerTerminatorDialect(dialect) {
			return endsWithMerge(s.Text)
		}
		return isOracleDialect(dialect) && isPLSQLUnitKind(s.Kind)
	case *ast.MergeStatement:
		return s != nil && isSQLServerTerminatorDialect(dialect)
	}
	return false
}

// TerminatedStatements reports, for every statement of tree, whether
// RequiresTerminator holds for it in dialect (CommentLayout.Terminated). It
// returns nil for a nil tree and when no statement needs it, which avoids an
// allocation on the common path.
func TerminatedStatements(tree *ast.AST, dialect string) []bool {
	if tree == nil || (!isOracleDialect(dialect) && !isSQLServerTerminatorDialect(dialect)) {
		return nil
	}
	var out []bool
	for i, stmt := range tree.Statements {
		if !RequiresTerminator(stmt, dialect) {
			continue
		}
		if out == nil {
			out = make([]bool, len(tree.Statements))
		}
		out[i] = true
	}
	return out
}

// endsWithMerge reports whether text, a statement kept as written, ends with
// a MERGE statement: a MERGE keyword comes after its last ";". A ";" after
// any SQL Server statement is valid, so a false positive (a MERGE keyword
// that does not start the last nested statement) only adds a harmless ";".
func endsWithMerge(text string) bool {
	if !containsFold(text, "MERGE") {
		return false // the common case: no tokenizing
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(keywords.DialectSQLServer)
	tokens, err := tkz.TokenizeString(text)
	if err != nil {
		return false
	}
	merge := false
	for _, tok := range tokens {
		switch {
		case tok.Token.Type == models.TokenTypeSemicolon:
			merge = false
		case tok.Token.Type == models.TokenTypeMerge,
			tok.Token.Type == models.TokenTypeKeyword && strings.EqualFold(tok.Token.Value, "MERGE"):
			merge = true
		}
	}
	return merge
}

// containsFold reports whether s contains the ASCII upper-case word w in
// any letter case, without allocating.
func containsFold(s, w string) bool {
	for i := 0; i+len(w) <= len(s); i++ {
		if strings.EqualFold(s[i:i+len(w)], w) {
			return true
		}
	}
	return false
}

// isPLSQLUnitKind reports whether a UtilityStatement kind, as the Oracle
// parser records it, is a PL/SQL unit: "BEGIN", "DECLARE", or "CREATE"
// followed by PROCEDURE, FUNCTION, PACKAGE, TRIGGER or TYPE (the kind may
// carry a second word, such as "CREATE PACKAGE BODY" or "CREATE TYPE BODY").
func isPLSQLUnitKind(kind string) bool {
	switch kind {
	case "BEGIN", "DECLARE":
		return true
	}
	rest, ok := strings.CutPrefix(kind, "CREATE ")
	if !ok {
		return false
	}
	if i := strings.IndexByte(rest, ' '); i >= 0 {
		rest = rest[:i]
	}
	switch rest {
	case "PROCEDURE", "FUNCTION", "PACKAGE", "TRIGGER", "TYPE":
		return true
	}
	return false
}

// isOracleDialect reports whether dialect names Oracle, aliases included.
func isOracleDialect(dialect string) bool {
	if dialect == "" {
		return false
	}
	if dialect == string(keywords.DialectOracle) {
		return true
	}
	d, err := keywords.ResolveDialect(dialect)
	return err == nil && d == keywords.DialectOracle
}

// isSQLServerTerminatorDialect reports whether dialect names SQL Server,
// aliases included.
func isSQLServerTerminatorDialect(dialect string) bool {
	if dialect == "" {
		return false
	}
	if dialect == string(keywords.DialectSQLServer) {
		return true
	}
	d, err := keywords.ResolveDialect(dialect)
	return err == nil && d == keywords.DialectSQLServer
}

// terminateLast appends ";" to part when the statement it renders keeps its
// terminator as the last statement (see RequiresTerminator) and part does
// not end with one yet.
func terminateLast(stmt ast.Statement, part, dialect string) string {
	if part == "" || strings.HasSuffix(part, ";") || !RequiresTerminator(stmt, dialect) {
		return part
	}
	return part + ";"
}

// isBatchSeparator reports whether stmt is a SQL Server GO line.
func isBatchSeparator(stmt ast.Statement) bool {
	_, ok := stmt.(*ast.BatchSeparator)
	return ok
}
