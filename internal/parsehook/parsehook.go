// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package parsehook holds parser entry points that exist only for other
// packages of this module and are not part of the public parser API.
package parsehook

import (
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
