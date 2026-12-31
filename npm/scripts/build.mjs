// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const dist = join(root, "npm", "dist");
const env = { ...process.env, GOOS: "js", GOARCH: "wasm" };

const goroot = execFileSync("go", ["env", "GOROOT"], { cwd: root, env, encoding: "utf8" }).trim();
const runtime = ["lib", "misc"]
  .map((directory) => join(goroot, directory, "wasm", "wasm_exec.js"))
  .find(existsSync);
if (!runtime) {
  throw new Error(`wasm_exec.js not found in ${goroot}`);
}

mkdirSync(dist, { recursive: true });
// The npm bridge uses neither live database schemas nor query fingerprints.
// Strip debug names and omit checkout metadata from the distributed binary.
execFileSync("go", [
  "build", "-trimpath", "-pgo=off", "-tags", "gosqlx_npm",
  "-ldflags=-s -w", "-buildvcs=false",
  "-o", "npm/dist/gosqlx.wasm", "./wasm/",
], { cwd: root, env, stdio: "inherit" });
copyFileSync(runtime, join(dist, "wasm_exec.js"));
copyFileSync(join(goroot, "LICENSE"), join(dist, "LICENSE"));
for (const name of ["LICENSE", "NOTICE"]) {
  copyFileSync(join(root, name), join(root, "npm", name));
}
