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

// Package transpiler converts SQL from one dialect to another by parsing the
// input SQL, applying a chain of rewrite rules that mutate dialect-specific
// AST constructs in place, and then reformatting the result.
//
// Rewrites are keyed by the construct and the target dialect, whatever the
// source is: ILIKE for targets without it, FETCH FIRST for LIMIT-only targets,
// || for SQL Server, auto-increment columns, typed literals, common vendor
// functions and column types. A few pair rule sets remain (MySQL → PostgreSQL,
// PostgreSQL → MySQL, PostgreSQL → SQLite); MariaDB uses the MySQL ones.
//
// All cross-dialect pairs apply common row-limit, operator, identifier and
// string-literal rewrites. Constructs without a safe equivalent return an error.
//
// Coverage is best-effort. Transpile translates every construct in its tables
// correctly or returns an *UnsupportedConstructError, and the output must parse
// with the target dialect's parser. It cannot check what an unlisted function
// means, so such a function passes through unchanged. Three stages apply:
//   - translateSource rewrites source constructs that have an exact
//     equivalent (MySQL "text" strings, T-SQL string +, ISNULL, NVL, ...).
//   - checkTarget walks the rewritten tree against the support tables in
//     hazards.go and refuses constructs the target lacks (ClickHouse FINAL,
//     ON DUPLICATE KEY, Oracle ROWNUM, sequences, ...).
//   - verifyTarget re-parses the rendered SQL with the target dialect's parser.
//
// SQL that both dialects accept but evaluate differently is rewritten where
// the tree proves its meaning: default NULL ordering (translateNullOrdering),
// date plus or minus whole days, MySQL DIV and / of whole numbers, the CAST
// types MySQL and MariaDB reject, and ClickHouse's default values for LAG /
// LEAD and ROLLUP (rules.NewPlan), and the scope of ORDER BY and LIMIT after
// a set operation and the set quantifiers (translateSetTails,
// fixSetOperands), GREATEST / LEAST with a NULL argument and REGEXP_REPLACE;
// ambiguous target references in a joined UPDATE or DELETE, SET lists
// that read an earlier assignment across MySQL and the anti-join to ClickHouse
// are refused; a date operand of unknown type, and an operand of + or -
// shown to be a date or time for targets that read dates as numbers, and
// ClickHouse LAG/LEAD without a default as a source, are refused. The rest is
// copied unchanged: a DATE column plus a number,
// ClickHouse ROLLUP as a source, division of columns, integer
// casts outside MySQL and MariaDB targets,
// CONCAT with NULL, Oracle's empty string, collation-dependent and
// string-to-number comparisons. Both lists, checked on live engines, are in
// https://github.com/ajitpratap0/GoSQLX/blob/main/docs/CLI_GUIDE.md#semantic-rewrites
//
// Example:
//
//	result, err := transpiler.Transpile(
//	    "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)",
//	    keywords.DialectMySQL,
//	    keywords.DialectPostgreSQL,
//	)
//	// result: "CREATE TABLE t (id SERIAL PRIMARY KEY)"
package transpiler

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/emptyinput"
	"github.com/ajitpratap0/GoSQLX/internal/parsehook"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

// RewriteRule is a function that mutates an AST statement in-place to rewrite
// dialect-specific constructs. It returns an error if rewriting fails.
type RewriteRule func(stmt ast.Statement) error

// Transpile parses sql in the from dialect, applies all registered rewrite
// rules for the (from → to) dialect pair, and returns the reformatted SQL.
//
// If from == to, the SQL is parsed and reformatted with no rewrites applied.
// All cross-dialect pairs apply common rewrites in addition to any registered
// dialect-specific rules.
// SQL Server GO batch scopes cannot be represented in other dialects and
// return an error rather than dropping boundaries or repeat counts.
// Operators and literals whose meaning depends on the dialect (^ as power or
// XOR, PostgreSQL prefix operators, SQL Server money literals, Snowflake
// object constants) are rewritten for the target or return an error; see
// retargetOperators.
//
// A construct the target cannot express is an *UnsupportedConstructError. When
// several are found, in one statement or in more, they are returned together
// as an *UnsupportedConstructsError; errors.As with an
// *UnsupportedConstructError then finds the first one.
//
// Comments are kept, written so that the target reads them as comments. In
// another dialect optimizer hints and MySQL executable comments become plain
// comments that do nothing. In the same dialect they stay as they are, and one
// that cannot be put back at its place is an error wrapping
// formatter.ErrUnplaceableComment.
//
// Input with no statements (empty, whitespace-only, comment-only or only
// ";") returns "" and no error.
//
// DuckDB is parsed and formatted, but not translated yet: any other dialect
// paired with it is an *UnsupportedConstructError.
//
// Dialect names are resolved with keywords.ResolveDialect (any casing, plus
// the pg/mssql/... aliases); an unknown name is an error.
func Transpile(sql string, from, to keywords.SQLDialect) (string, error) {
	return TranspileWithOptions(sql, from, to, Options{})
}

// TranspileWithOptions uses source schema information when it is supplied.
func TranspileWithOptions(sql string, from, to keywords.SQLDialect, opts Options) (string, error) {
	f, err := keywords.ResolveDialect(string(from))
	if err != nil {
		return "", fmt.Errorf("transpile: source dialect: %w", err)
	}
	t, err := keywords.ResolveDialect(string(to))
	if err != nil {
		return "", fmt.Errorf("transpile: target dialect: %w", err)
	}
	if err := refuseDuckDB(sql, f, t); err != nil {
		return "", err
	}
	if opts.Schema == "" {
		return transpile(sql, f, t, true)
	}
	env, err := readColumnTypes(opts.Schema, f)
	if err != nil {
		return "", err
	}
	defer ast.ReleaseAST(env.tree)
	env.arithmetic = strings.ContainsAny(sql, "/+-") ||
		rules.IntegerCastDiffers(f, t) && (containsFold(sql, "cast") || strings.Contains(sql, "::"))
	return transpileWithSchema(sql, f, t, true, env)
}

// refuseDuckDB refuses every translation from or to DuckDB: its SQL is parsed
// and formatted, but no rewrite covers it, so its output could mean something
// else. Input with no statements has nothing to translate.
func refuseDuckDB(sql string, from, to keywords.SQLDialect) error {
	if from == to || from != keywords.DialectDuckDB && to != keywords.DialectDuckDB || emptyinput.HoldsNoStatements(sql, from) {
		return nil
	}
	if vendorSyntaxNeeded(sql, from, to) || from == dPostgres && postgresVendorSyntaxNeeded(sql) {
		if err := vendorRefusalBeforeDuckDB(sql, from, to); err != nil {
			return err
		}
	}
	construct := "translation from DuckDB"
	if to == keywords.DialectDuckDB {
		construct = "translation to DuckDB"
	}
	return &UnsupportedConstructError{
		Construct: construct,
		Target:    to,
		Reason:    construct + " is not supported yet",
	}
}

func transpile(sql string, from, to keywords.SQLDialect, prefilter bool) (string, error) {
	return transpileWithSchema(sql, from, to, prefilter, nil)
}

func transpileWithSchema(sql string, from, to keywords.SQLDialect, prefilter bool, env *columnTypesEnv) (string, error) {
	// Use ParseWithDialect so the tokenizer and parser understand dialect-
	// specific syntax (e.g. MySQL backtick identifiers, PG ILIKE, etc.).
	//
	// Executable comments (/*! .. */) stay comments: their content may be
	// MySQL-only SQL that the target would reject, so it is not rewritten.
	var tree *ast.AST
	var err error
	if from == to {
		tree, err = parser.ParseWithDialectKeepingExecutableComments(sql, from)
	} else {
		// The target decides which names are delimited.
		tree, err = parsehook.ParseForRetarget(sql, from, to)
	}
	if err != nil {
		// Input with no statements (empty, whitespace, comments or only ";")
		// has nothing to transpile: empty output, as gosqlx.Format and
		// gosqlx.Validate treat it. Checked only after a failed parse, so
		// valid input pays nothing.
		if emptyinput.HoldsNoStatements(sql, from) {
			return "", nil
		}
		return "", fmt.Errorf("parse: %w", err)
	}
	// The tree is pooled on return: rewrite rules must not retain node
	// references beyond this call.
	defer ast.ReleaseAST(tree)
	// Analysis-only bodies must be opaque to both rewrite and refusal passes.
	// The tree belongs to this call, so release detached statements here.
	dropRoutineBodies(tree.Statements)
	if from != to {
		// Runs before the release above (defers run last in, first out).
		defer opaqueTSQLControlFlow(tree.Statements)()
	}
	// Every statement is checked even after one is refused, so that the error
	// names all the constructs to fix (refusals.go).
	refused := refusals{to: to}
	if to != keywords.DialectSQLServer {
		for i, stmt := range tree.Statements {
			if _, ok := stmt.(*ast.BatchSeparator); ok {
				refused.add(i, &UnsupportedConstructError{
					Construct: "SQL Server GO batch separator",
					Target:    to,
					Reason:    fmt.Sprintf("SQL Server GO batch scopes are not supported in %s", to),
				})
				break // one mention covers every GO line
			}
		}
	}

	// Only a SQL Server tree holds compound assignments.
	if from == keywords.DialectSQLServer && to != from {
		expandCompoundAssignments(tree.Statements)
	}

	checkSourceTypes(tree, sql, from, to, &refused)

	// Oracle WITH FUNCTION / PROCEDURE declarations are PL/SQL text kept
	// verbatim; no other target can run them, so fail closed instead of
	// emitting them unchanged.
	if from == keywords.DialectOracle && to != keywords.DialectOracle {
		for i, stmt := range tree.Statements {
			if hasWithDeclarations(stmt) {
				refused.add(i, &UnsupportedConstructError{
					Construct: "Oracle WITH FUNCTION/PROCEDURE declarations",
					Target:    to,
				})
			}
		}
	}

	// Prefilters are superset tests on source bytes: false positives only cost
	// a walk; false negatives would change output or error order.
	src := scanSource(sql)
	// The tokenizer emits TokenTypeStringConcat only for two adjacent |, and
	// the parser's OR and concatenation parsing are the only producers of
	// PipesOr and ||; no rewrite rule creates either.
	ruleList := rulesForSource(from, to, !prefilter || src.pipe)
	checkPredicates := predicateCheckNeeded(sql, from, to)
	// BigQuery and Redshift have no hazard table, so screen for grouping,
	// the engine syntax and the few other checks they share with the named
	// targets.
	checkTargets := !prefilter || targetCheckNeeded(sql, to) || warehouseCheckNeeded(sql, from, to)
	// No rule creates a GROUPING() call, so one can only come from the
	// source text.
	words := ^wordSet(0) // skips nothing
	if prefilter {
		words = findWords(sql)
	}
	checkTargets = checkTargets || words.has(wordNamedSyntax) && (to == dBigQuery || to == dRedshift)
	groupingCalls := words.has(wordGrouping)
	hints := from != to && needsHints(sql, from, words)
	nameCase := nameCaseNeeded(sql, from, to, prefilter)
	population := populationAggregatesNeeded(sql, from, to, prefilter)
	// Bind parameters and variables need the source token order (params.go).
	params := newParamStage(sql, from, to, prefilter)
	// The rewrites into the target's own forms (target_rewrites.go).
	gaps := findGaps(sql, words, src, from, to, prefilter)
	rowForms := screenRowForms(sql, words, from, to, prefilter)
	// LIMIT BY can introduce an ORDER BY when the source has none.
	orderBy := nullOrderingNeeded(from, to) && (words.has(wordOrder) || rowForms.limitBy)
	// Every set operation is spelled with one of these words.
	setOps := words.has(wordUnion | wordExcept | wordIntersect | wordMinus)
	bigQueryForms := bigQueryFormsNeeded(sql, from, to, setOps)
	setTails := setOps && from != to && setTailsNeeded(from, to)
	nullKeys := from != to && words.has(wordOrder) && words.has(wordNull)
	countAll := countAllNeeded(from, to) && words.has(wordAll)
	translate := !prefilter || translateSourceNeeded(sql, src, from)
	oracleClocks := from == dOracle && to == dRedshift && (containsFold(sql, "sysdate") || containsFold(sql, "systimestamp"))
	// Calls and writes whose text both dialects accept but whose result
	// differs (meaning_calls.go, meaning_dml.go).
	calls := from != to && (sourceOperatorsNeeded(sql, from) || words.has(wordsOfMeaning) || dateCallsNeeded(words, sql, from, to) || strings.IndexByte(sql, '\\') >= 0 && containsFold(sql, "like") ||
		to == keywords.DialectClickHouse && (hasNestedSelect(sql) || words.has(wordNull) && listsNull(sql)))
	joinComparisons := calls && to == dClickHouse && words.has(wordJoin) &&
		(mysqlFamily(from) && strings.Contains(sql, "<=>") || from == dSQLite && operatorWord(sql, "is"))
	// The IF screen covers IFNULL and TIMESTAMPDIFF as well.
	dumpCalls := mysqlFamily(from) && !mysqlFamily(to) && to != dGeneric && to != "" && words.has(wordIf|wordLocate|wordSigned|wordInstr)
	var dumpLines []int
	var clickHouse aliasResolver
	if dumpCalls && strings.IndexByte(sql, '`') >= 0 {
		dumpLines = lineOffsets(sql)
	}
	writes := from != to && (words.has(wordUpdate|wordDelete) || to == keywords.DialectClickHouse && words.has(wordLeft))
	// Decided once: it reads the whole source, so asking again for every
	// statement would make a script cost its length squared.
	// The ILIKE rewrite wraps both operands in LOWER, so a long chain of
	// ILIKE operators grows deeper than the source and can reach the 512
	// nesting guard; see rewritesILike.
	// src.forms flags the engine-specific expression forms (hasEngineFormWord).
	retarget := !prefilter || src.ops || src.forms || (rewritesILike(to) && containsILike(sql)) ||
		retargetsModulo(sql, src, from, to)
	// The parser marks a tree that holds a form of postgresCoverageSyntax.
	vendorForms := from != to && (!prefilter || from == dPostgres && tree.HasPostgreSQLForms() && postgresVendorSyntaxNeeded(sql) ||
		tree.HasSourceForms() || vendorSyntaxNeeded(sql, from, to))
	for i, stmt := range tree.Statements {
		if q, ok := stmt.(*ast.TableQuery); ok && to != dMySQL && to != dGeneric {
			if s := tableQuerySelect(q); s != nil {
				stmt, tree.Statements[i] = s, s
			}
		}
		_, describe := stmt.(*ast.DescribeStatement)
		if vendorForms || from != to && (describe && from == dClickHouse || administrativeVendorCandidate(stmt, from)) {
			if err := checkVendorSyntax(stmt, from, to); err != nil {
				refused.add(i, err)
				continue
			}
		}
		if err := typedUtilityRefusal(stmt, from, to); err != nil {
			refused.add(i, err)
			continue
		}
		// The checks that only read the tree, and translateSource, go through
		// the whole statement and report all they find; the later stages then
		// still run. A rewrite that fails part of the way leaves the statement
		// half translated, where a later check could blame a construct that
		// would have been translated, so it ends the statement.
		array := checkPredicates && checkEnginePredicates(stmt, from, to, i, &refused)
		// BigQuery reads names that differ only in letter case as one name
		// (bigquery_name_case.go).
		if nameCase {
			var clash *UnsupportedConstructError
			checkNameCase(stmt, from, func(a, b sourceName, what string) {
				if clash == nil {
					clash = nameCaseRefusal(a, b, what, to)
				}
			})
			if clash != nil {
				refused.add(i, clash)
			}
		}
		if bigQueryForms {
			if err := checkBigQueryForms(stmt, to); err != nil {
				refused.add(i, err)
			}
		}
		// Statements kept as written whose meaning is the source engine's
		// (prepared statements, procedural units for BigQuery and Redshift).
		if err := checkStatementUnit(stmt, from, to); err != nil {
			refused.add(i, err)
			continue
		}
		// Source-side semantic rewrites see the tree exactly as parsed, so they
		// run before any rule re-quotes or retargets it (see hazards.go).
		var types *statementTypes
		if env != nil && from != to {
			types = env.read(stmt)
		}
		if rowForms.rownum {
			translateRownum(stmt, to, i, &refused)
		}
		if translate {
			if err := translateSource(stmt, from, to, oracleClocks); err != nil {
				refused.add(i, err)
			}
		}
		if writes {
			checkRowMeaning(stmt, from, to, i, &refused)
		}
		// Before NULL ordering copies sort keys into CASE expressions.
		if dumpCalls {
			if err := translateDumpCalls(stmt, sql, dumpLines, to); err != nil {
				refused.add(i, err)
			}
		}
		if calls || array {
			if err := translateCalls(stmt, sql, from, to, joinComparisons); err != nil {
				refused.add(i, err)
				continue
			}
		}
		// BigQuery has no ALL quantifier; it is the default (count_all.go).
		if countAll {
			dropCountAll(stmt)
		}
		// ORDER BY NULL sorts nothing; PostgreSQL and SQL Server reject it.
		if nullKeys {
			dropNullSortKeys(stmt)
		}
		// MySQL STDDEV and VARIANCE are population aggregates; this
		// needs source positions, so it runs before the rules.
		if population {
			if err := populationAggregates(stmt, sql, to); err != nil {
				refused.add(i, err)
			}
		}
		// The scope of the clauses after a set operation differs between
		// engines (set_tails.go); NULL placement then sees each ORDER BY where
		// it sorts.
		if setTails {
			if stmt, err = translateSetTails(stmt, from, to); err != nil {
				refused.add(i, err)
				continue
			}
			tree.Statements[i] = stmt
		}
		// ClickHouse reads a select-list alias name as the alias across the
		// SELECT; other engines read a column (clickhouse_alias.go). This runs
		// once a trailing set-operation ORDER BY sits in the SELECT whose
		// aliases ClickHouse reads it with, and before NULL placement re-spells
		// the sort keys.
		if from == keywords.DialectClickHouse && to != keywords.DialectClickHouse {
			if rowForms.prewhere {
				translatePrewhere(stmt)
			}
			if err := clickHouse.translateForms(stmt, sql, words, i, &refused); err != nil {
				refused.add(i, err)
				continue
			}
		}
		if env != nil && from != to {
			if err := env.translate(stmt, types, to); err != nil {
				refused.add(i, err)
				continue
			}
		}
		rowForms.rewrite(stmt, sql, from, to, i, &refused)
		if words.has(wordQualify) && lowerQualify(from, to) {
			translateQualify(stmt, from, to, i, &refused)
		}
		// Default NULL placement differs between engines; it is made explicit
		// on the tree as parsed, before rules rewrite the keys (null_ordering.go).
		if orderBy {
			if stmt, err = translateNullOrdering(stmt, from, to); err != nil {
				refused.add(i, err)
				continue
			}
			tree.Statements[i] = stmt
		}
		// ON CONFLICT and ON DUPLICATE KEY UPDATE for a target that spells
		// them another way (upsert.go).
		if from != to {
			var err error
			before := tree.Statements[:i]
			if env != nil {
				before = env.before(stmt, before)
			}
			if stmt, err = translateUpsert(stmt, before, from, to); err != nil {
				refused.add(i, err)
			}
			stmt = translateDML(stmt, from, to, i, &refused)
			if from == dSQLServer && to != dPostgres && to != dRedshift && to != dGeneric {
				stmt = selectIntoTable(stmt, sql, to, i, &refused)
			}
			tree.Statements[i] = stmt
			if err := translateQueryForms(stmt, from, to, words, hints); err != nil {
				refused.add(i, err)
				continue
			}
		}
		if err := applyRules(ruleList, stmt); err != nil {
			refused.add(i, err)
			if _, ok := errors.AsType[rules.TypeErrors](err); !ok {
				continue
			}
		}
		if from != to && (words.has(wordStringAgg|wordGroupConcat|wordListagg) || from == dClickHouse && words.has(wordClickHouse)) {
			if err := translateTextAggregates(stmt, from, to); err != nil {
				refused.add(i, err)
				continue
			}
		}
		// RetargetOperators acts on ops spellings, $ money, { objects and U& escapes.
		// Its formKeep regrouping is repeated by the formatter's dialect pass.
		// Its 512 nesting guard cannot trigger on parser-built trees without these
		// bytes: parser.MaxRecursionDepth is 100. U& is caught by '&'; <-, =>,
		// and := are conservative pairs; W7-05 owns pruning. This list mirrors
		// pkg/sql/ast/retarget_operators.go and retarget_bitwise.go.
		if retarget && !clickHouse.lambda {
			if err := retargetOperators(stmt, from, to); err != nil {
				refused.add(i, err)
				continue
			}
		}
		// Parenthesized set-operation operands the target rejects are
		// rewritten once the rules have settled their row limits.
		if setOps && from != to {
			if err := fixSetOperands(stmt, from, to); err != nil {
				refused.add(i, err)
				continue
			}
		}
		// Constructs the target cannot represent fail here, after the rules had
		// their chance to rewrite them, instead of being emitted (hazards.go).
		if checkTargets {
			if err := checkTarget(stmt, from, to, groupingCalls, gaps); err != nil {
				refused.add(i, err)
				continue
			}
		}
		if from != to {
			if mysqlFamily(from) {
				if err := wholeDefaults(stmt, to); err != nil {
					refused.add(i, err)
					continue
				}
			}
			parenthesizeDefaults(stmt, to)
		}
		// requoteDataType (ast/data_type_quotes.go) is the identity without
		// ", ` or [. The parser inserts these only from quoted type tokens
		// (typeNameTokenSQL) or [ tokens; rules only assign bare type names.
		// SetNameQuoteStyle still runs: names can have content delimiters.
		requoteIdentifiers(stmt, from, to, !prefilter || src.typeDelim || src.nonASCII)
	}
	// Parameters are numbered per statement in source order, after every
	// rule had its chance to move or drop them.
	if params != nil {
		params.bind(tree, &refused)
	}

	// Re-render string literals for the target dialect (escaping and
	// introducers); see retargetStringLiterals.
	// Type "string" is set only by parser/string_literal.go's
	// newStringLiteral; all 11 callers consume string tokens. Their openers
	// contain ', " or $, or a non-ASCII byte (Unicode quote delimiters).
	if !prefilter || src.quote || src.nonASCII {
		for i, stmt := range tree.Statements {
			if refused.has(i) {
				continue
			}
			if err := retargetStringLiterals(stmt, from, to); err != nil {
				refused.add(i, err)
			}
		}
	}
	if refused.any() {
		if params == nil {
			checkOutputs(tree, sql, from, to, &refused)
		}
		return "", fmt.Errorf("rewrite: %w", refused.err(tree))
	}

	// Format the whole tree so client batch separators retain their scope. The
	// target decides dialect-specific spellings such as MINUS versus EXCEPT
	// and set-operation grouping.
	style := ast.CompactStyle()
	style.Dialect = string(to)
	out, err := formatter.FormatASTChecked(tree, style)
	if err != nil && from == to {
		// The formatter does not know that the tree is already in this dialect
		// and refuses forms no other dialect has, such as SQL Server's
		// @g.ToString(). They need no rewrite here: write the tree as parsed.
		style.SourceDialect = string(from)
		out, err = formatter.FormatASTChecked(tree, style)
	}
	if err != nil {
		return "", fmt.Errorf("format: %w", err)
	}
	// Targets that bind by position get their final spelling once the
	// output order of the parameters is known.
	if params != nil {
		if out, err = params.finish(out); err != nil {
			return "", fmt.Errorf("rewrite: %w", err)
		}
	}
	if from != to && to == keywords.DialectBigQuery {
		if err := checkBigQueryNames(out); err != nil {
			if params == nil {
				checkOutputs(tree, sql, from, to, &refused)
			}
			return "", fmt.Errorf("rewrite: %w", refused.or(tree, refusal(err, to)))
		}
	}
	// Every named database target must accept the output, including targets
	// without hazard tables. Generic/default targets and same-dialect runs
	// retain their permissive reformatting behavior.
	if from != to && to != "" && to != keywords.DialectGeneric {
		if err := verifyTarget(out, to); err != nil {
			if params == nil {
				checkOutputs(tree, sql, from, to, &refused)
			}
			if !refused.any() {
				nameVerification(tree, sql, out, from, &refused, err)
			}
			return "", fmt.Errorf("rewrite: %w", refused.err(tree))
		}
	}
	if mayHaveComment(sql, from) {
		if out, err = withComments(tree, sql, out, from, to, style, params); err != nil {
			return "", fmt.Errorf("comments: %w", err)
		}
	}
	return out, nil
}

// applyRules runs rules over stmt in order and stops at the first error, but
// for refused types: those are returned once the other rules have run.
func applyRules(list []RewriteRule, stmt ast.Statement) error {
	var types rules.TypeErrors
	for _, rule := range list {
		if err := rule(stmt); err != nil {
			more, ok := errors.AsType[rules.TypeErrors](err)
			if !ok {
				return err
			}
			types = append(types, more...)
		}
	}
	if len(types) == 0 {
		return nil
	}
	return types
}

// refusal returns err as an *UnsupportedConstructError for target to, the one
// error type of every transpile refusal. An error that already is one (or
// wraps one) is returned unchanged; any other rewrite error keeps its text as
// the Reason and stays reachable through Unwrap.
func refusal(err error, to keywords.SQLDialect) error {
	var uc *UnsupportedConstructError
	if errors.As(err, &uc) {
		return err
	}
	var te *rules.TypeError
	if errors.As(err, &te) {
		return &UnsupportedConstructError{Construct: te.Construct, Target: to, Reason: te.Reason, Hint: te.Hint, Cause: err}
	}
	return &UnsupportedConstructError{Construct: err.Error(), Target: to, Reason: err.Error(), Cause: err}
}

// sourceFeatures records possible source constructs; ops indicates an operator,
// literal or nesting that ast.RetargetOperators rewrites or refuses. percent
// marks a '%' byte: the modulo operator, which ast.RetargetOperators rewrites
// only for Oracle and BigQuery targets (MOD), so other targets skip the walk
// for the LIKE patterns that '%' mostly comes from.
type sourceFeatures struct{ pipe, quote, nonASCII, typeDelim, ops, forms, percent bool }

const (
	srcPipe uint8 = 1 << iota
	srcQuote
	srcNonASCII
	srcTypeDelim
	srcOps
	// srcPair marks bytes that set srcOps only when the next byte completes a
	// retargetable two-byte spelling (<<, <-, >>, ->, =>, :=).
	srcPair
	srcPercent
)

// srcClass maps every byte to its scanSource flags, so the hot loop is one
// table load per byte and only pair-opening bytes take the branch below.
var srcClass = func() (t [256]uint8) {
	t['|'] = srcPipe | srcOps
	t['\''] = srcQuote
	t['$'] = srcQuote | srcOps
	t['"'] = srcQuote | srcTypeDelim
	t['`'] = srcTypeDelim
	t['%'] = srcPercent
	t['['] = srcTypeDelim
	for _, c := range []byte("^&#~@?!{") {
		t[c] = srcOps
	}
	for _, c := range []byte("<>-=:") {
		t[c] = srcPair
	}
	for c := 0x80; c < 256; c++ {
		t[c] = srcNonASCII
	}
	return t
}()

func scanSource(sql string) sourceFeatures {
	var acc uint8
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		k := srcClass[c]
		if k == 0 {
			continue
		}
		if k&srcPair != 0 {
			if i+1 < len(sql) {
				n := sql[i+1]
				switch c {
				case '<':
					if n == '<' || n == '-' {
						acc |= srcOps
					}
				case '>', '-', '=':
					if n == '>' {
						acc |= srcOps
					}
				case ':':
					if n == '=' {
						acc |= srcOps
					}
				}
			}
			continue
		}
		acc |= k
	}
	return sourceFeatures{
		pipe:      acc&srcPipe != 0,
		quote:     acc&srcQuote != 0,
		nonASCII:  acc&srcNonASCII != 0,
		typeDelim: acc&srcTypeDelim != 0,
		ops:       acc&srcOps != 0,
		forms:     hasEngineFormWord(sql),
		percent:   acc&srcPercent != 0,
	}
}

// translateSourceNeeded is the source-byte prefilter of translateSource. For
// a MySQL, MariaDB or BigQuery source (stringDoubleQuotes) the walk can only
// act on an Identifier with QuoteStyle '"' (replaceSlot):
// dropDual, retargetPlus, translateFunction and the current-time rewrites are
// Oracle or SQL Server only, and markArithmetic only feeds those. Such an
// identifier comes from a '"' byte or from a Unicode quote delimiter the
// tokenizer reads as '"', which src.nonASCII covers. No earlier stage of
// transpile sets QuoteStyle. Every other source keeps the walk.
func translateSourceNeeded(sql string, src sourceFeatures, from keywords.SQLDialect) bool {
	if from == keywords.DialectOracle || from == keywords.DialectSQLServer || !stringDoubleQuotes(from) {
		return true
	}
	return src.nonASCII || strings.IndexByte(sql, '"') >= 0
}

// rewritesILike reports whether the target lacks ILIKE, so the ILIKE rule
// replaces each operator with LOWER(a) LIKE LOWER(b).
func rewritesILike(to keywords.SQLDialect) bool {
	switch to {
	case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectSQLServer,
		keywords.DialectOracle, keywords.DialectSQLite:
		return true
	}
	return false
}

// retargetsModulo reports whether sql may hold a modulo operator or call that
// ast.RetargetOperators rewrites for the pair: '%' or the MOD operator become
// MOD(x, n) for Oracle and BigQuery, which have no '%'; the MOD operator
// becomes '%' outside MySQL, MariaDB and ClickHouse; MOD(x, n) becomes x % n
// for SQL Server and takes a NULLIF divisor for Oracle; ClickHouse
// modulo(x, n) becomes the target's modulo; SQLite '%' operands get its
// integer conversion; Oracle MOD(x, n) keeps MOD(x, 0) = x.
func retargetsModulo(sql string, src sourceFeatures, from, to keywords.SQLDialect) bool {
	if from == to {
		return false
	}
	if from == keywords.DialectSQLite && src.percent {
		return true
	}
	switch to {
	case keywords.DialectOracle, keywords.DialectBigQuery:
		return src.percent || containsMOD(sql)
	case keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectClickHouse:
		// These have the MOD operator and function; only ClickHouse modulo()
		// and Oracle MOD() change.
		return (from == keywords.DialectClickHouse || from == keywords.DialectOracle) && containsMOD(sql)
	}
	// MOD(x, n) for SQL Server, the MOD operator, ClickHouse modulo() and
	// Oracle MOD() for every other target.
	return containsMOD(sql)
}

// sourceScanned, when a test sets it, receives the length of each source that
// containsMOD or containsILike reads.
var sourceScanned func(int)

// containsMOD reports whether sql contains the letters MOD in any case, a
// superset test for the MySQL, MariaDB and ClickHouse MOD operator and the
// MOD and modulo functions.
func containsMOD(sql string) bool {
	if sourceScanned != nil {
		sourceScanned(len(sql))
	}
	for i := 0; i+3 <= len(sql); i++ {
		if sql[i]|0x20 == 'm' && sql[i+1]|0x20 == 'o' && sql[i+2]|0x20 == 'd' {
			return true
		}
	}
	return false
}

// containsILike reports whether sql contains the letters ILIKE in any case. It
// is a superset test: a match inside a string or comment only costs a walk.
func containsILike(sql string) bool {
	if sourceScanned != nil {
		sourceScanned(len(sql))
	}
	const word = "ilike"
	for i := 0; i+len(word) <= len(sql); i++ {
		if sql[i]|0x20 != 'i' {
			continue
		}
		j := 1
		for ; j < len(word); j++ {
			if sql[i+j]|0x20 != word[j] {
				break
			}
		}
		if j == len(word) {
			return true
		}
	}
	return false
}

// targetCheckNeeded reports whether checkTarget must walk a statement of
// sql for target to: always for a target with a support table, and for
// BigQuery and Redshift when sql may hold a grouping or vendor-specific
// form (checkOpenSourceSyntax), in any letter case. Other SQL keeps
// the fast path.
func targetCheckNeeded(sql string, to keywords.SQLDialect) bool {
	if hazardKnown(to) {
		return true
	}
	if !groupingKnown(to) {
		return false
	}
	for _, word := range [...]string{"group", "totals", "create", "alter", "using", "variadic", "json", "interval", "not", "insert", "update", "delete", "merge", "{"} {
		if containsFold(sql, word) {
			return true
		}
	}
	return false
}

// hasWithDeclarations reports whether any WITH clause under stmt carries
// verbatim PL/SQL declarations (Oracle WITH FUNCTION / PROCEDURE).
func hasWithDeclarations(stmt ast.Statement) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch w := n.(type) {
		case *ast.WithClause:
			if w != nil && w.Declarations != "" {
				found = true
			}
		case ast.WithClause:
			if w.Declarations != "" {
				found = true
			}
		}
		return !found
	})
	return found
}

// hasEngineFormWord reports whether sql may contain an engine-specific
// expression form that ast.RetargetOperators refuses for targets without it
// (ast/retarget_forms.go): a keyword of those forms, or a ')' followed by '.'
// (member access on a call result), or '::' (SQL Server static member). False
// positives only cost a walk.
func hasEngineFormWord(sql string) bool {
	start := -1
	for i := 0; i <= len(sql); i++ {
		var c byte
		if i < len(sql) {
			c = sql[i]
		}
		word := c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if word {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if isEngineFormWord(sql[start:i]) {
				return true
			}
			start = -1
		}
		if i+1 < len(sql) && (c == ')' && sql[i+1] == '.' || c == ':' && sql[i+1] == ':') {
			return true
		}
	}
	return false
}

func isEngineFormWord(w string) bool {
	switch len(w) {
	case 4:
		return strings.EqualFold(w, "ZONE") || strings.EqualFold(w, "JSON")
	case 5:
		return strings.EqualFold(w, "LOCAL") || strings.EqualFold(w, "TREAT") || strings.EqualFold(w, "EMPTY")
	case 6:
		return strings.EqualFold(w, "PRETTY")
	case 7:
		return strings.EqualFold(w, "WRAPPER")
	case 8:
		return strings.EqualFold(w, "INTERVAL") || strings.EqualFold(w, "PREVIOUS") || strings.EqualFold(w, "SIMILAR")
	case 9:
		return strings.EqualFold(w, "RETURNING")
	case 10:
		return strings.EqualFold(w, "JSON_VALUE") || strings.EqualFold(w, "JSON_QUERY")
	case 13:
		return strings.EqualFold(w, "JSON_ARRAYAGG")
	case 14:
		return strings.EqualFold(w, "JSON_OBJECTAGG") || strings.EqualFold(w, "JSON_SERIALIZE") ||
			strings.EqualFold(w, "JSON_TRANSFORM")
	}
	return false
}

func dropRoutineBodies(stmts []ast.Statement) {
	for _, stmt := range stmts {
		switch s := stmt.(type) {
		case *ast.UtilityStatement:
			if s.Body != nil {
				ast.ReleaseStatements([]ast.Statement{s})
			}
		case *ast.CreateTriggerStatement:
			dropRoutineBodies(s.Body)
		}
	}
}
