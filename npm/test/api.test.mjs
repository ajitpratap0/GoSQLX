// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { before, test } from "node:test";
import { GoSQLXError, load } from "../index.js";

const dialect = { dialect: " PG " };
const translation = { from: "POSTGRES", to: "mysql" };
const schema = { schema: "CREATE TABLE users (id INT, name TEXT)", dialect: "pg" };
const badSQL = "SELECT\nFROM";
const lexicalError = "SELECT '";
let sql;
let first;
let second;
let globalsBefore;
let globalsAfter;

function runtimeGlobals() {
  return Object.getOwnPropertyNames(globalThis)
    .filter((name) => ["Go", "fs", "path", "process"].includes(name) || name.startsWith("gosqlx"))
    .map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
}

before(async () => {
  const originalGo = Object.getOwnPropertyDescriptor(globalThis, "Go");
  Object.defineProperty(globalThis, "Go", { value: {}, configurable: true });
  try {
    globalsBefore = runtimeGlobals();
    first = load();
    second = load();
    sql = await first;
    globalsAfter = runtimeGlobals();
  } finally {
    if (originalGo) {
      Object.defineProperty(globalThis, "Go", originalGo);
    } else {
      delete globalThis.Go;
    }
  }
});

test("parallel loads share one instance and restore runtime globals", async () => {
  assert.equal(first, second);
  assert.equal(await second, sql);
  assert.equal(await load(), sql);
  assert.deepEqual(Object.fromEntries(globalsAfter), Object.fromEntries(globalsBefore));
});

test("parse preserves AST JSON v1", () => {
  assert.deepEqual(sql.parse("select 1", dialect), {
    version: 1,
    node_type: "AST",
    Statements: [{
      node_type: "SelectStatement",
      Columns: [{ node_type: "LiteralValue", Value: "1", Type: "int" }],
      Pos: { Line: 1, Column: 1 },
    }],
    StatementStarts: [{ Line: 1, Column: 1 }],
    StatementEnds: [{ Line: 1, Column: 9 }],
  });
  assert.deepEqual(sql.parse(""), { version: 1, node_type: "AST" });
});

test("validate returns syntax failures and unchecked statements with camelCase keys", () => {
  assert.deepEqual(sql.validate("SELECT 1", dialect), {
    valid: true,
    uncheckedStatements: { count: 0, statements: [] },
  });
  for (const input of [badSQL, lexicalError]) {
    const result = sql.validate(input, dialect);
    assert.equal(result.valid, false);
    assert.match(result.error, /line \d+, column \d+/);
  }
  const procedural = sql.validate("CREATE PROCEDURE p AS BEGIN SELECT 1; END", { dialect: "mssql" });
  assert.equal(procedural.valid, true);
  assert.equal(procedural.uncheckedStatements.count, 1);
  assert.equal(procedural.uncheckedStatements.statements[0].line, 1);
});

test("format returns SQL without dropping comments", () => {
  assert.equal(sql.format("select 1", dialect), "SELECT 1");
  assert.equal(sql.format("-- keep"), "-- keep");
});

test("lint returns violations and parse errors with camelCase keys", () => {
  const result = sql.lint("select 1", dialect);
  assert.equal(result.passed, true);
  assert.equal(result.warningCount, 1);
  assert.equal(result.violations[0].ruleName, "Keyword Case Consistency");
  const broken = sql.lint(badSQL, dialect);
  assert.equal(broken.passed, false);
  assert.match(broken.parseError, /expected column expression/);
  assert.equal(broken.parseErrorSpan.line, 2);
  assert.equal(broken.parseErrorSpan.endColumn, 5);
  assert.equal(sql.lint(lexicalError).passed, false);
});

test("analyze returns its security and optimization reports", () => {
  const result = sql.analyze("select * from t", dialect);
  assert.equal(result.security.totalCount, 0);
  assert.ok(Array.isArray(result.security.findings));
  assert.equal(result.optimization.complexity, "simple");
  assert.equal(result.optimization.suggestions[0].ruleId, "OPT-001");
  assert.match(result.optimization.suggestions[0].suggestedSql, /SELECT/);
});

test("highlight uses end-exclusive UTF-16 offsets", () => {
  assert.deepEqual(sql.highlight("select '😀'", dialect), {
    spans: [
      { start: 0, end: 6, category: "keyword" },
      { start: 7, end: 11, category: "string" },
    ],
  });
});

test("highlight marks the rest of unfinished SQL as an error", () => {
  assert.equal(sql.highlight(lexicalError).spans.at(-1).category, "error");
  assert.equal(sql.highlight(badSQL).spans.length, 2);
});

test("optimize returns advice", () => {
  const advice = sql.optimize("select * from t", dialect);
  assert.equal(advice.suggestions[0].ruleId, "OPT-001");
  assert.ok(advice.score < 100);
});

test("checkSchema and lineage read the schema", () => {
  assert.deepEqual(sql.checkSchema("select name from users", schema), { valid: true, issues: [] });
  const { valid, issues } = sql.checkSchema("select nme from users", schema);
  assert.equal(valid, false);
  assert.match(issues[0].message, /nme/);
  assert.equal(issues[0].column, 8);
  assert.deepEqual(sql.lineage("select name n from users", schema), {
    complete: true,
    outputs: [{ ordinal: 1, name: "n", resolved: true, inputs: [{ schema: "default", table: "users", column: "name" }] }],
    issues: [],
  });
  assert.throws(() => sql.lineage("select 1"), TypeError);
  assert.throws(() => sql.lineage("select 1", { schema: "CREATE TABLE (" }), { source: "schema", line: 1, column: 14 });
  assert.throws(() => sql.checkSchema("select 1", { schema: "select 1" }), { source: "schema", message: /no CREATE TABLE/ });
});

test("transpile returns translated SQL and requires both dialects", () => {
  assert.equal(sql.transpile("select ifnull(a, 0) from t", { from: "mysql", to: "pg" }), "SELECT COALESCE(a, 0) FROM t");
  assert.throws(() => sql.transpile("select 1"), TypeError);
  assert.throws(() => sql.transpile("select 1", { from: "pg" }), TypeError);
  assert.throws(() => sql.transpile("select 1", { to: "mysql" }), TypeError);
});

for (const name of ["parse", "format", "analyze", "transpile", "optimize", "checkSchema", "lineage"]) {
  test(`${name} throws positioned errors for invalid SQL`, () => {
    const options = name === "transpile" ? translation : schema;
    for (const [input, line, column] of [[badSQL, 2, 1], [lexicalError, 1, 8]]) {
      assert.throws(() => sql[name](input, options), (error) => {
        assert.ok(error instanceof GoSQLXError);
        assert.equal(error.name, "GoSQLXError");
        assert.equal(error.line, line);
        assert.equal(error.column, column);
        return true;
      });
    }
  });
}

for (const name of ["parse", "validate", "format", "lint", "analyze", "highlight", "transpile", "optimize", "checkSchema", "lineage"]) {
  test(`${name} rejects unknown dialects and non-string SQL`, () => {
    const unknown = name === "transpile" ? { ...translation, from: "bogus" } : { ...schema, dialect: "bogus" };
    assert.throws(() => sql[name]("select 1", unknown), {
      name: "GoSQLXError",
      message: /Unknown SQL dialect "bogus"/,
    });
    assert.throws(() => sql[name](42, unknown), { name: "TypeError", message: "SQL must be a string" });
  });
}

test("transpile also rejects unknown target dialects", () => {
  assert.throws(() => sql.transpile("select 1", { ...translation, to: "bogus" }), GoSQLXError);
});

test("JavaScript dialect names and aliases match the Go resolver", async () => {
  const [keywords, aliases, js] = await Promise.all([
    readFile(new URL("../../pkg/sql/keywords/dialect.go", import.meta.url), "utf8"),
    readFile(new URL("../../pkg/sql/dialect/capabilities.go", import.meta.url), "utf8"),
    readFile(new URL("../index.js", import.meta.url), "utf8"),
  ]);
  const constants = new Map([...keywords.matchAll(/^\s*(Dialect\w+)\s+SQLDialect = "([^"]+)"/gm)]
    .map(([, name, value]) => [name, value]));
  const allDialects = keywords.match(/func AllDialects\(\).*?\{[\s\S]*?\[\]SQLDialect\{([^}]+)}/)[1];
  const canonical = [...allDialects.matchAll(/\bDialect\w+/g)].map(([name]) => {
    assert.ok(constants.has(name), `Missing Go constant ${name}`);
    return constants.get(name);
  });
  const aliasTable = aliases.match(/var aliasNames = map\[string\]Dialect\{([^}]+)}/)[1];
  const goAliases = [...aliasTable.matchAll(/"([^"]+)":/g)].map(([, name]) => name);
  const jsList = js.match(/const dialects = new Set\(\[([^\]]+)\]\)/)[1];
  const jsNames = [...jsList.matchAll(/"([^"]+)"/g)].map(([, name]) => name);
  assert.deepEqual(jsNames.sort(), [...canonical, ...goAliases].sort());
  for (const name of jsNames) {
    assert.equal(sql.validate("select 1", { dialect: name.toUpperCase() }).valid, true, name);
  }
});
