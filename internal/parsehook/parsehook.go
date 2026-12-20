// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package parsehook holds parser entry points that exist only for other
// packages of this module and are not part of the public parser API.
package parsehook

import (
	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// ParseForRetarget parses sql in dialect like
// parser.ParseWithDialectKeepingExecutableComments, for a tree that is
// rendered for another dialect: a double-quoted name in a dialect where
// "..." may be a string (MySQL, MariaDB, SQLite, BigQuery) keeps its quotes
// only when the name needs them, since the target decides the delimiters.
// pkg/transpiler uses it. It is installed by pkg/sql/parser.
var ParseForRetarget func(sql string, dialect keywords.SQLDialect) (*ast.AST, error)

// ParseTokensWithSource is parser.ParseWithDialect(sql, dialect) for a caller
// that has already tokenized sql: tokens must be what a tokenizer set to
// dialect returns for sql (executable comments kept or not makes no
// difference outside MySQL and MariaDB), and they must stay valid until it
// returns. It saves the second tokenization while keeping the source text the
// Oracle execute-line check reads. pkg/gosqlx uses it for formatting. It is
// installed by pkg/sql/parser.
var ParseTokensWithSource func(tokens []models.TokenWithSpan, sql string, dialect keywords.SQLDialect) (*ast.AST, error)

// ParseTokensForFormat parses tokens for a format entry point. tokens are
// what a tokenizer set to dialect (already resolved; "" for none, which
// parses without a dialect) returns for sql with executable comments kept,
// and they must stay valid until the formatted SQL is built: the tree holds
// their values. The parse is the one the format entry points made before:
// parser.ParseWithDialect's for Oracle, whose execute-line check reads sql,
// and a pooled parser's ParseFromModelTokens otherwise.
//
// cert.OK reports that the renderer writes every case-significant word of
// sql as sql spells it, so formatter.RestoreSourceCase would not change the
// formatted SQL and internal/spellgate may skip it once the formatted SQL
// keeps the quoting cert counts (spellgate.Quoted; see
// pkg/sql/parser/source_spelling.go). release, never nil, holds the pooled
// parser until the caller is done formatting, as the format entry points
// did before: call its Release once, on every path (defer it). The caller
// also releases tree with ast.ReleaseAST. It is installed by pkg/sql/parser.
var ParseTokensForFormat func(tokens []models.TokenWithSpan, sql string, dialect keywords.SQLDialect) (tree *ast.AST, cert spellgate.Certificate, release Releaser, err error)

// Releaser returns what a parse borrowed from the pools.
type Releaser interface {
	Release()
}
