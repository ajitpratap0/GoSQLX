// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { test } from "node:test";
import { promisify } from "node:util";

const exec = promisify(execFile);
const entry = new URL("../index.js", import.meta.url);
const wasm = new URL("../dist/gosqlx.wasm", import.meta.url);

async function checkInChild(setup, input) {
  await exec(process.execPath, ["--input-type=module", "--eval", `
    import assert from "node:assert/strict";
    import { readFile } from "node:fs/promises";
    import { load } from ${JSON.stringify(entry.href)};
    ${setup}
    const sql = await load(${input});
    assert.equal(sql.format("select 1"), "SELECT 1");
    assert.ok(!Object.hasOwn(globalThis, "Go"));
    assert.ok(!Object.getOwnPropertyNames(globalThis).some((name) => name.startsWith("gosqlx")));
  `], { timeout: 10000 });
}

test("a Node process exits naturally after use", async () => {
  await checkInChild("", "");
});

test("loads from an ArrayBuffer and a WebAssembly.Module", async () => {
  const setup = `const bytes = (await readFile(new URL(${JSON.stringify(wasm.href)}))).buffer;`;
  await checkInChild(setup, "{ wasm: bytes }");
  await checkInChild(setup, "{ wasm: await WebAssembly.compile(bytes) }");
});

test("loads from an HTTP URL and a Response", async (t) => {
  const bytes = await readFile(wasm);
  let requests = 0;
  const server = createServer((request, response) => {
    requests++;
    assert.equal(request.url, "/gosqlx.wasm");
    response.writeHead(200, { "Content-Type": "application/wasm" });
    response.end(bytes);
  });
  t.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const url = JSON.stringify(`http://127.0.0.1:${server.address().port}/gosqlx.wasm`);
  await checkInChild("", `{ wasm: new URL(${url}) }`);
  await checkInChild("", `{ wasm: await fetch(${url}) }`);
  assert.equal(requests, 2);
});
