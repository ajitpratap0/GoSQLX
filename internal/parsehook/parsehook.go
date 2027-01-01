// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package parsehook holds parser entry points that exist only for other
// packages of this module and are not part of the public parser API.
package parsehook

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// ParseForRetarget parses sql in dialect like
// parser.ParseWithDialectKeepingExecutableComments, for a tree that is
// rendered for another dialect: a double-quoted name in a dialect where
// "..." may be a string (MySQL, MariaDB, SQLite, BigQuery) keeps its quotes
// only when the name needs them, since the target decides the delimiters. A
// name the source delimits keeps its delimiters when the engine of target
// reserves it, also where the source's own engine does not.
// pkg/transpiler uses it. It is installed by pkg/sql/parser.
var ParseForRetarget func(sql string, dialect, target keywords.SQLDialect) (*ast.AST, error)

// ParseTokensWithSource is parser.ParseWithDialect(sql, dialect) for a caller
// that has already tokenized sql: tokens must be what a tokenizer set to
// dialect returns for sql (executable comments kept or not makes no
// difference outside MySQL and MariaDB), and they must stay valid until it
// returns. It saves the second tokenization while keeping the source text the
// Oracle execute-line check reads. pkg/gosqlx uses it for formatting. It is
// installed by pkg/sql/parser.
var ParseTokensWithSource func(tokens []models.TokenWithSpan, sql string, dialect keywords.SQLDialect) (*ast.AST, error)
