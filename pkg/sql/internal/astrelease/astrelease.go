// Copyright 2026 GoSQLX Contributors
// SPDX-License-Identifier: Apache-2.0

// Package astrelease is the internal hook through which pkg/sql/parser tells
// pkg/sql/ast that a tree it just built contains no pooled nodes, so
// ast.ReleaseAST can return the container in O(1) instead of walking the tree,
// and returns the pooled expressions a failed parse dropped.
//
// It exists because the parser and ast packages must not widen the public API
// of ast. The hook is importable only from packages under pkg/sql.
package astrelease

// MarkParserBuilt records on tree (an *ast.AST) that the parser built it and
// drew pooledDraws nodes from the ast pools while doing so. A count of zero
// lets ast.ReleaseAST skip the release walk; a non-zero count leaves the full
// walk in place. It is a no-op until package ast has been initialised, which
// every importer of the parser guarantees.
//
// ast assigns this variable from its init function.
var MarkParserBuilt = func(tree any, pooledDraws int) {}

// ReleaseDropped returns node, an expression the parser drew from an ast
// pool and then dropped when the parse of the expression holding it failed,
// to its pool. Only node itself is released, not its children: the parser
// releases every pooled node it drew and dropped on its own, and the others
// are left to the garbage collector. It is a no-op for any other value, and
// until package ast has been initialised.
//
// ast assigns this variable from its init function.
var ReleaseDropped = func(node any) {}
