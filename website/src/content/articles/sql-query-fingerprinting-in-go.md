---
title: "Normalizing and fingerprinting SQL queries in Go"
description: "How pkg/fingerprint turns SQL into a stable shape and a SHA-256 key: what gets redacted, the v2 token-based form versus the legacy AST form, limits."
date: 2026-12-06
tags: [go, sql, fingerprint, observability]
---

A production database tends to run the same small set of query shapes over and over, each time with different literals. A slow-query log that lists `WHERE customer_id = 17` and `WHERE customer_id = 912` on separate lines is useless for finding the worst offender. You want one row per shape, with a count and a total time.

That requires a function that maps a query to a canonical form and a short key. The `pkg/fingerprint` package in GoSQLX does this with two main functions: `Normalize` returns the canonical text, and `Fingerprint` returns a SHA-256 key of that text. This post covers what the canonical form contains, why the default implementation reads tokens instead of an AST, how the older AST-based mode differs, and where grouping can go wrong.

## What it does

```go
package main

import (
	"fmt"
	"log"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
)

func main() {
	queries := []string{
		`SELECT id, name FROM users WHERE id = 42 AND status = 'active'`,
		`select id,   name from users where id = 7 and status = 'closed'`,
		"SELECT id, name\n  FROM users -- lookup\n WHERE id = 9 AND status = 'x'",
		`SELECT id, name FROM users WHERE id IN (1, 2, 3)`,
		`SELECT id, name FROM users WHERE id IN (4, 5, 6, 7, 8)`,
		`SELECT id, name FROM users WHERE id = $1`,
	}
	for _, q := range queries {
		n, err := fingerprint.Normalize(q)
		if err != nil {
			log.Fatal(err)
		}
		fp, err := fingerprint.Fingerprint(q)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s\n  %s\n", n, fp[:15])
	}
}
```

Output (fingerprints truncated to 15 characters):

```text
SELECT id, name FROM users WHERE id = ? AND status = ?
  v2:73d62b2cdd17
SELECT id, name FROM users WHERE id = ? AND status = ?
  v2:73d62b2cdd17
SELECT id, name FROM users WHERE id = ? AND status = ?
  v2:73d62b2cdd17
SELECT id, name FROM users WHERE id IN (?)
  v2:7f3279ef2c86
SELECT id, name FROM users WHERE id IN (?)
  v2:7f3279ef2c86
SELECT id, name FROM users WHERE id = $1
  v2:220beaa3eb44
```

The first three queries differ in literal values, keyword case, whitespace and a comment, and they share one fingerprint. Both `IN` lists collapse to `IN (?)`, so a list of three and a list of five are the same shape. That matters in practice: an ORM that expands `IN` per batch size would otherwise produce a different shape for every batch size. The package comment in `pkg/fingerprint/doc.go` lists the full rule set; the main points are that keywords are upper-cased, data literals become `?`, and repeated `IN` elements and `VALUES` rows collapse.

Existing placeholders (`$1`, `?`, `:name`) are kept as they are. A query that already uses bind parameters is already in shape form, and rewriting its placeholders would only merge shapes that the application itself distinguishes.

## Rules beyond literals

Several rules go further than replacing values, because the goal is to group queries that mean the same thing:

```go
q := `SELECT u.id FROM users AS u INNER JOIN orders o ON o.uid = u.id WHERE u.id IN (1, 2, 3) ORDER BY u.id ASC LIMIT 10`
n, err := fingerprint.Normalize(q)
```

The result is:

```text
SELECT u.id FROM users u JOIN orders o ON o.uid = u.id WHERE u.id IN (?) ORDER BY u.id LIMIT ?
```

The alias `AS`, the redundant `INNER`, and the default `ASC` are gone, and the `LIMIT` value is redacted. So `INNER JOIN` and `JOIN` group together, as do `FROM users AS u` and `FROM users u`. Multi-row inserts behave the same way: `INSERT INTO t (a, b) VALUES (1, 'x'), (2, 'y'), (3, 'z')` normalizes to `INSERT INTO t(a, b) VALUES (?, ?)`, so a bulk insert of 3 rows and one of 3000 share a key.

Two things are deliberately not normalized. Identifier case is preserved, so `SELECT Name FROM Users` and `select name from users` have different fingerprints. Databases differ in how they fold unquoted identifiers, and the package does not fold them. If your logs mix cases for the same table, canonicalize the case in your application or logging layer before you call the package. `doc.go` also says structurally significant literals are retained, so not every literal becomes `?`.

## Why the default reads tokens, not an AST

Through v1.17 the package tokenized the SQL, parsed it into an AST, replaced every `LiteralValue` node with `?` using an `ast.Visitor`, and printed the tree back with `formatter.FormatStatementChecked` in compact style. That implementation still exists as `ModeLegacy` (`pkg/fingerprint/legacy.go`). It has a clean description, but three costs.

It rejects SQL the parser does not understand. A fingerprinting pipeline sees whatever the database logged, including vendor extensions and statements cut off by a log line limit. The legacy mode returns an error for these. For example, in legacy mode `SELECT * FROM t WHERE a = ?` fails with `unexpected token: QUESTION`, and `SELEC FROM WHERE` fails with `expected statement, got IDENTIFIER`.

It couples the key to the formatter. A change to how the formatter prints a node, such as its identifier quoting rules, can change the normal form and so change stored fingerprints; the v1.18 migration notes list identifier quoting among the changes that require recomputing them.

It does more work per query than the job needs: the parser builds nodes, then the formatter walks them again. This article quotes no numbers; `pkg/fingerprint/fingerprint_bench_test.go` is the place to measure on your own hardware.

The default mode, `ModeTokens`, skips the parser. `normalizeTokens` in `pkg/fingerprint/tokens.go` tokenizes the input with a pooled tokenizer, then makes one pass over the tokens, appending to a pooled byte buffer that is hashed with SHA-256. The rules apply at any nesting depth: the frame stack starts with room for 32 levels and grows beyond that. Because there is no parser, the pass also accepts statements that the parser would reject. The tokenizer-level errors still surface: an unterminated string returns `fingerprint: tokenization failed` with error code E1002, and an input with no statement tokens returns `ErrEmpty`.

The trade-off is that every rule is written against token sequences. The token pass cannot ask the AST whether a number is a `LIMIT` value, so it tracks small amounts of context itself (frames for parentheses, pending aliases, whether a `SELECT` was seen). The cost is a larger set of edge cases, which is why the test suite is large. The package has golden files, a fuzz target (`FuzzNormalizeV2`), an equivalence suite that compares against the legacy path, and `TestNormalizeV2Idempotent`, which checks that normalizing already-normalized text does not change it.

## Options, versions and migration

Both modes go through the `Options` struct:

```go
legacy := fingerprint.Options{Mode: fingerprint.ModeLegacy}
lf, err := fingerprint.FingerprintWithOptions(q, legacy)
if err != nil {
	log.Fatal(err)
}
vf, err := fingerprint.Fingerprint(q)
if err != nil {
	log.Fatal(err)
}
fmt.Println(len(lf), fingerprint.VersionOf(lf))
fmt.Println(len(vf), fingerprint.VersionOf(vf))
```

```text
64 1
67 2
```

A v2 fingerprint is `v2:` followed by 64 lowercase hex characters, 67 bytes, so it does not fit in a `CHAR(64)` column. A legacy fingerprint is 64 bytes with no prefix. `VersionOf` returns 2, 1 or 0 for invalid input, which lets a table hold both during a migration. `ModeLegacy` with an empty dialect reproduces the v1.17 output byte for byte, so you can keep reading old keys while you recompute stored ones. Migration notes are in [docs/MIGRATION.md](https://github.com/ajitpratap0/GoSQLX/blob/main/docs/MIGRATION.md).

`Options.Dialect` takes a `keywords.SQLDialect`. It defaults to PostgreSQL when empty, matching v1.17, and an unknown value returns `fingerprint: unsupported dialect "nope"`. The dialect changes how the tokenizer reads quotes. With MySQL, MariaDB or BigQuery, double-quoted text is a string literal, so it is redacted:

```go
for _, d := range []keywords.SQLDialect{"", keywords.DialectMySQL} {
	n, err := fingerprint.NormalizeWithOptions(`SELECT "a" FROM t WHERE x = "b"`, fingerprint.Options{Dialect: d})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("dialect %q: %s\n", d, n)
}
```

```text
dialect "": SELECT a FROM t WHERE x = b
dialect "mysql": SELECT ? FROM t WHERE x = ?
```

The default treats `"a"` as an identifier and drops the quotes because the name does not need them. The MySQL reading is a deliberate coarsening: a MySQL server running with `ANSI_QUOTES` treats double quotes as identifiers, and the package redacts them anyway.

## Putting it to work

Grouping a slow-query log is a map keyed by fingerprint. This program keeps the first normalized text for each key and counts the rest:

```go
groups := map[string]*group{}
for _, q := range logLines {
	fp, err := fingerprint.Fingerprint(q)
	if err != nil {
		log.Printf("skip %q: %v", q, err)
		continue
	}
	if g, ok := groups[fp]; ok {
		g.count++
		continue
	}
	shape, err := fingerprint.Normalize(q)
	if err != nil {
		log.Fatal(err)
	}
	groups[fp] = &group{shape: shape, count: 1}
}
```

Run against seven sample statements, sorted by count:

```text
3  SELECT * FROM orders WHERE customer_id = ?
2  UPDATE carts SET total = ? WHERE id = ?
2  SELECT * FROM orders WHERE customer_id IN (?)
```

The same key works as a cache tag for query-plan or result caches, a rate-limit bucket ("at most N executions of this shape per second"), or a metric label. For metric labels, store the fingerprint and keep the normalized text in a side table, since a 67-byte hash is not readable on a dashboard.

The functions are safe to call concurrently. The tokenizer and the output buffer come from pools, and `crossconsumer_race_test.go` runs the consumers in parallel under the race detector; see [sync.Pool for AST nodes without races](/blog/sync-pool-ast-nodes-without-races/) for how the pooling is kept safe, and [the zero-copy tokenizer](/blog/zero-copy-sql-tokenizer-in-go/) for the tokenizer the fingerprint pass sits on.

## Limits

The normalized text is a grouping key, not SQL. `doc.go` says it is not guaranteed to be parseable SQL, so treat it as a label and do not execute it or feed it to a parser. A statement like `SHOW server_version` normalizes without error, but because identifier case is kept, `SHOW SERVER_VERSION` gets a different v2 fingerprint. The legacy formatter upper-cases some bare identifiers in contextual grammar positions, so those two are equal in legacy mode.

`Normalize` does not validate syntax. `SELEC FROM WHERE` returns `SELEC FROM WHERE` with no error in the default mode. If you need to reject malformed SQL, check it separately, for instance with the parser, as in [blocking SQL injection with AST analysis](/blog/blocking-sql-injection-with-ast-analysis/).

Stability has a scope. The v2 normal form is versioned, and the `v2:` prefix lets stored keys be told apart from other versions through `VersionOf`. Within a version, the same SQL and the same options give the same key, and `TestNormalizeV2Idempotent` checks that normalizing normalized text changes nothing. Changing `Options.Dialect` between runs can change the keys, and upgrading the library across a release that changes the rules can too, which is why the docs advise recomputing stored fingerprints.

Finally, merging is lossy by design. Two queries with different `LIMIT` values share a shape, so a shape alone cannot tell you that one caller pages by 10 and another by 10,000. Keep timing and row counts per execution, and use the fingerprint only as the grouping key.
