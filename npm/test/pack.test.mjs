// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";

const exec = promisify(execFile);

test("the packed tarball contains only the files listed in package.json", async (t) => {
  const cwd = new URL("../", import.meta.url);
  const { files } = JSON.parse(await readFile(new URL("package.json", cwd), "utf8"));
  const directory = await mkdtemp(join(tmpdir(), "gosqlx-pack-"));
  t.after(() => rm(directory, { recursive: true, force: true }));

  const { npm_execpath: npm } = process.env;
  const packArgs = ["pack", "--json", "--pack-destination", directory];
  const { stdout } = npm
    ? await exec(process.execPath, [npm, ...packArgs], { cwd })
    : await exec("npm", packArgs, { cwd });
  const [tarball] = JSON.parse(stdout);
  assert.deepEqual(tarball.files.map(({ path }) => path).sort(), ["package.json", ...files].sort());
  assert.ok((await readFile(join(directory, tarball.filename))).length > 0);
});
