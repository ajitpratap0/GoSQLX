// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package fingerprint provides SQL normalization and SHA-256 fingerprints.
//
// The default ModeTokens uses normal form version 2: keywords become uppercase,
// data literals become question marks, redundant aliases and join modifiers
// disappear, and repeated IN elements and VALUES rows collapse. Keyword name
// parts adjacent to a dot retain their case, including ASC; only other ASC
// tokens are dropped. Identifier case, placeholders and structurally significant
// literals are retained. Delimited names keep any quotes needed to preserve
// their meaning in the selected dialect. With Options.Dialect set to mysql,
// mariadb or bigquery, double-quoted tokens follow the string-literal rules,
// including redaction and existing literal-alias exceptions. This deliberately
// coarsens ANSI_QUOTES identifiers in MySQL and MariaDB. Default and PostgreSQL
// dialects retain double-quoted identifier handling; legacy mode is unchanged.
// Session variables retain their spelling, including @@version and
// @@session.sql_mode.
// Redaction includes LIMIT/OFFSET, FETCH/TOP, typed literals and utility
// statements; repeated question-mark placeholders also collapse in IN lists
// and VALUES rows. Normalized text is a grouping key, not guaranteed to be
// parseable SQL. Parser limitations include implicit aliases without AS in
// RETURNING, projections, subqueries and view queries, redacted SRID values,
// and transaction batches without statement separators. Placeholders in
// positions such as LIMIT ? can also prevent parsing. All normalization rules
// apply at every nesting depth, including beyond 32 frames; the frame stack
// grows as needed.
// Token-stream normalization reports lexical errors, but does not validate SQL
// syntax. Callers that require syntax validation should validate SQL separately.
//
// Version-2 fingerprints consist of "v2:" and 64 lowercase hexadecimal SHA-256
// characters (67 bytes, requiring wider storage than CHAR(64)). VersionOf
// distinguishes them from the unprefixed legacy values.
// For migration, ModeLegacy with an empty Options.Dialect reproduces the v1.17
// parse-and-format normal form and fingerprint byte for byte. Either recompute
// stored fingerprints or use both versions during a transition. Explicit
// dialects are supported in both modes, but legacy dialect-specific values have
// no v1.17 compatibility guarantee.
//
// ModeFolded is an opt-in variant of ModeTokens with "v3:" fingerprints
// (VersionFolded). It folds every bind-parameter style to ?: ?, ?N, $N,
// :N, :name, :"name", @name, %s, %(name)s (also psycopg %b and %t) and
// ClickHouse {name:Type}, and the MySQL and MariaDB user variables @'name',
// @"name" and @`name`, which name the same variable as @name. With the
// postgresql or redshift dialect @name keeps its spelling: there @ is the
// absolute-value operator, so @a is abs(a) of a column. A sign
// written directly before a numeric literal is dropped where only an operand
// can follow, so x = -1 and x = 1 match, while -a, -(1), -? and a - 1
// versus a + 1 stay distinct. That includes the counts after LIMIT, OFFSET,
// FETCH FIRST and NEXT, TOP (SQL Server, Redshift and ClickHouse, right
// after SELECT, DISTINCT or ALL), a window frame unit (ROWS, RANGE or GROUPS
// after ORDER BY, PARTITION BY or OVER (), and a cursor FETCH or MOVE with
// RELATIVE, ABSOLUTE, FORWARD or BACKWARD, and the operand after IS [NOT]
// DISTINCT FROM, NOT BETWEEN and the other NOT operators, FROM in
// SUBSTRING(s FROM -1), SET x TO, RETURNING, and BETWEEN SYMMETRIC or
// ASYMMETRIC (PostgreSQL). A keyword where an operand starts
// may be a column name (SELECT offset - 1, first - 1, from - 1), so a sign
// after it is kept; after a value (FROM t LIMIT -1) the keyword introduces
// an operand and the sign is dropped. Forms that only look like binds keep
// their ModeTokens spelling: Snowflake @stage, $1 stage columns and $var
// session variables, $name outside SQLite, name parts such as t.$1 and the
// Oracle trigger records :NEW.x and :OLD.x, array slices such as a[:n],
// col:field paths, a % s, account names such as 'app'@'host', database
// links such as t@link, and a ClickHouse brace whose type is not a type
// name ({a:0}, {a:A { }}).
//
// An @name that is declared or assigned is a name, not a value, and keeps
// its spelling in every position of its list: DECLARE @a INT, @b INT,
// EXEC p @a = 1, @b = 2, EXEC @rc = p, an output argument (EXEC p @a OUTPUT,
// EXEC p @x = @a OUT), SET @a = 1, @b = 2, @a := 1, and in
// SQL Server SELECT @a = 1, @b = 2. A MySQL or MariaDB user variable being
// assigned is written as @name whatever its quotes (@`my var` when the name
// needs them), so SET @'a' = 1 and SET @a = 1 match. Every other @name
// folds: SQL cannot tell a bind parameter from a local variable that is
// read, so DECLARE @x INT = 1; SELECT a FROM t WHERE b = @x folds @x in the
// SELECT, and a SQL Server table variable folds too (SELECT * FROM @t
// normalizes to SELECT * FROM ?). A statement with none of these has the
// ModeTokens normal form. Repeated IN-list elements and VALUES rows collapse
// as in ModeTokens, so IN ($1, $2, $3) normalizes to IN (?).
//
// Grouping can split queries that legacy treats as equivalent when its formatter
// upper-cases bare identifier tokens in contextual grammar positions. For
// example, SHOW server_version and SHOW SERVER_VERSION have different version-2
// fingerprints because identifier case is preserved; their legacy fingerprints
// are equal.
package fingerprint
