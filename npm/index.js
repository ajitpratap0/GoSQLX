// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Canonical names and aliases from keywords.ResolveDialect.
const dialects = new Set([
  "generic", "postgresql", "mysql", "mariadb", "sqlserver", "oracle",
  "sqlite", "snowflake", "bigquery", "redshift", "clickhouse", "duckdb",
  "postgres", "pg", "mssql", "tsql", "sql-server", "sql_server",
  "sqlite3", "plsql", "pl/sql", "ch", "bq", "ansi", "standard",
]);

export class GoSQLXError extends Error {
  constructor(message, { line, column, source } = {}) {
    super(message);
    this.name = "GoSQLXError";
    if (source) {
      this.source = source;
    }
    if (line && column) {
      this.line = line;
      this.column = column;
    }
  }
}

function dialectName(name) {
  if (typeof name !== "string") {
    throw new TypeError("SQL dialect must be a string");
  }
  const normalized = name.trim().toLowerCase();
  if (normalized !== "" && !dialects.has(normalized)) {
    throw new GoSQLXError(`Unknown SQL dialect ${JSON.stringify(name)}`, { source: "dialect" });
  }
  return normalized;
}

function dialectArgs({ dialect = "" } = {}) {
  return [dialectName(dialect)];
}

function schemaArgs({ schema, dialect } = {}) {
  if (typeof schema !== "string") {
    throw new TypeError("schema must be a string of CREATE TABLE statements");
  }
  return [schema, ...dialectArgs({ dialect })];
}

function transpileArgs({ from, to } = {}) {
  if (from === undefined || to === undefined) {
    throw new TypeError("transpile requires both from and to dialects");
  }
  return [dialectName(from), dialectName(to)];
}

function camelCase(value) {
  if (Array.isArray(value)) {
    return value.map(camelCase);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  return Object.fromEntries(Object.entries(value).map(([key, field]) => [
    key.replace(/_([a-z])/g, (_, letter) => letter.toUpperCase()),
    camelCase(field),
  ]));
}

function checkResponse(response) {
  const message = response.parse_error ?? response.error;
  if (message) {
    const { source = "sql" } = response;
    const position = response.parse_error_span ?? response.error_span;
    if (position) {
      throw new GoSQLXError(message, { ...position, source });
    }
    // Go errors can wrap other positioned errors. Use the innermost position.
    const match = Array.from(message.matchAll(/\bline ([1-9]\d*),\s*column ([1-9]\d*)\b/gi)).at(-1);
    throw new GoSQLXError(message, { source, line: Number(match?.[1]), column: Number(match?.[2]) });
  }
  return response;
}

const text = (response) => checkResponse(response).result;

const operations = {
  parse: { result: checkResponse },
  validate: { result: camelCase },
  format: { result: text },
  lint: { result: camelCase },
  analyze: {},
  highlight: {},
  transpile: { options: transpileArgs, result: text },
  optimize: {},
  checkSchema: { options: schemaArgs },
  lineage: { options: schemaArgs },
};

function createAPI(exports) {
  const call = (name, ...args) => JSON.parse(exports[name](...args));
  return Object.fromEntries(Object.entries(operations).map(([name, operation]) => {
    const { options = dialectArgs, result = (response) => camelCase(checkResponse(response)) } = operation;
    return [name, (sql, opts) => {
      if (typeof sql !== "string") {
        throw new TypeError("SQL must be a string");
      }
      return result(call(name, sql, ...options(opts)));
    }];
  }));
}

async function compileWasm(source) {
  if (source instanceof WebAssembly.Module) {
    return source;
  }
  if (source instanceof ArrayBuffer) {
    return WebAssembly.compile(source);
  }
  if (typeof source === "string" || source instanceof URL) {
    const url = new URL(source, import.meta.url);
    if (url.protocol === "file:" && globalThis.process?.versions?.node) {
      // Keep the Node-only import out of browser bundles.
      const nodeFS = "node:fs/promises";
      const { readFile } = await import(/* webpackIgnore: true */ /* @vite-ignore */ nodeFS);
      return WebAssembly.compile(await readFile(url));
    }
    source = await fetch(url);
  }
  if (!(source instanceof Response)) {
    throw new TypeError("wasm must be a URL, Response, ArrayBuffer, or WebAssembly.Module");
  }
  if (!source.ok) {
    throw new Error(`Could not load GoSQLX WASM: HTTP ${source.status} ${source.statusText}`.trim());
  }
  return WebAssembly.compile(await source.arrayBuffer());
}

async function startGo(module) {
  const bindings = Object.keys(operations).map((name) => [
    name, `gosqlx${name[0].toUpperCase()}${name.slice(1)}`,
  ]);
  const published = ["Go", ...bindings.map(([, name]) => name)];
  const names = new Set([...published, "fs", "process", "path"]);
  for (const name of Object.getOwnPropertyNames(globalThis)) {
    if (name.startsWith("gosqlx")) {
      names.add(name);
    }
  }
  const saved = new Map([...names].map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]));

  try {
    // A previous runtime or application may already own these properties.
    for (const [name, descriptor] of saved) {
      if (descriptor?.configurable && published.includes(name)) {
        Object.defineProperty(globalThis, name, { value: undefined, writable: true, configurable: true });
      }
    }

    await import("./dist/wasm_exec.js");
    const go = new globalThis.Go();
    const instance = await WebAssembly.instantiate(module, go.importObject);
    // Go registers its functions synchronously. Observe startup errors without
    // waiting for the Go main function, which blocks for the lifetime of the API.
    await Promise.race([go.run(instance), Promise.resolve()]);

    const exports = {};
    for (const [name, binding] of bindings) {
      const fn = globalThis[binding];
      if (typeof fn !== "function") {
        throw new Error(`GoSQLX WASM did not register ${binding}`);
      }
      exports[name] = fn;
    }
    return createAPI(exports);
  } finally {
    for (const name of Object.getOwnPropertyNames(globalThis)) {
      if (name.startsWith("gosqlx") && !saved.has(name)) {
        delete globalThis[name];
      }
    }
    for (const [name, descriptor] of saved) {
      if (descriptor) {
        Object.defineProperty(globalThis, name, descriptor);
      } else {
        delete globalThis[name];
      }
    }
  }
}

let loading;

export function load({ wasm = new URL("./dist/gosqlx.wasm", import.meta.url) } = {}) {
  loading ??= compileWasm(wasm).catch((error) => {
    loading = undefined;
    throw error;
  }).then(startGo);
  return loading;
}
