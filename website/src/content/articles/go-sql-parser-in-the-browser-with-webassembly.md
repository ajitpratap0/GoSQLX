---
title: "Running a Go SQL parser in the browser with WebAssembly"
metaTitle: "Go SQL Parser in the Browser with WebAssembly"
description: "How the gosqlx.dev playground runs the Go SQL parser as js/wasm: the exported functions, a Web Worker, a 16 MB binary and a revalidating cache."
date: 2026-12-06
tags: [go, webassembly, playground, sql]
---

The playground at gosqlx.dev parses, formats, lints and transpiles SQL without sending it to a server. The page loads the same Go parser that the library and the CLI use, compiled to WebAssembly, and runs it in the visitor's browser. That keeps your queries on your machine, and the playground cannot drift from the parser, because there is no second implementation.

The price is a large binary and a runtime that has to start before the first keystroke is useful. This post covers how the build works, how the page talks to it, and the trade-offs behind the choices.

## One Go program, seven functions

The entry point is `wasm/main.go`, guarded by `//go:build js && wasm`. A WebAssembly module built with the standard toolchain has no way to export a Go function directly. Instead, `main` registers functions as globals on the JavaScript side with `syscall/js`, then blocks forever so the Go runtime stays alive:

```go
func main() {
	js.Global().Set("exampleValidate", js.FuncOf(validate))
	select {} // keep the runtime alive so JS can keep calling in
}
```

The real file does this for `gosqlxParse`, `gosqlxFormat`, `gosqlxLint`, `gosqlxValidate`, `gosqlxAnalyze`, `gosqlxHighlight` and `gosqlxTranspile`. Each takes SQL as the first argument and an optional dialect string as the second (`transpile` takes a source and a target dialect), and each returns one JSON string. Nothing richer crosses the boundary, because every `js.Value` conversion goes through the runtime and costs time. A string in, a string out is the cheapest contract and the easiest to test.

The playground opts into AST JSON v1 with `gosqlxParse(sql, dialect, 1)`, using an empty dialect string when no dialect is selected. Its document starts with `{"version":1,"node_type":"AST"}` and each AST node has a `node_type` label such as `SelectStatement` or `LiteralValue`. Object fields with Go zero values are omitted; an omitted field means that zero value. Explicit literal values such as `false`, `0`, and `""` remain present, and the tree viewer shows every emitted value. Omitted, null, and undefined versions also default to v1; version 0 is rejected with an error naming the supported version.

Here is the same shape as a runnable example, using `gosqlx.Validate`:

```go
func validate(_ js.Value, args []js.Value) any {
	if len(args) == 0 {
		b, _ := json.Marshal(map[string]any{"error": "no SQL provided"})
		return string(b)
	}
	out := map[string]any{"valid": true}
	if err := gosqlx.Validate(args[0].String()); err != nil {
		out = map[string]any{"valid": false, "error": err.Error()}
	}
	b, _ := json.Marshal(out)
	return string(b)
}
```

Built with `GOOS=js GOARCH=wasm` and loaded under Node with Go's `wasm_exec.js`, a valid query prints `{"valid":true}`. An invalid one such as `SELECT FROM WHERE` prints `{"error":"gosqlx: syntax error: Error E2002 at line 1, column 8: expected column expression, got FROM\n\n\nHint: SELECT requires at least one column expression before FROM\nHelp: https://github.com/ajitpratap0/GoSQLX/blob/main/docs/ERROR_CODES.md#E2002","valid":false}` with the error code, position and hint intact, because the browser build is the same code path as the native one. The real `validate` in `wasm/main.go` also takes an optional dialect and goes through `bridge.Validate`, so this is the shape, not a copy.

The logic behind the exports lives in `wasm/internal/bridge`, which has no `syscall/js` import. That is deliberate. The bridge package is plain Go, so its tests and benchmarks run natively under `go test`, and only the thin `main.go` layer needs the `js` build tag. `highlight` shows why the bridge exists at all: the Go tokenizer works in byte offsets, but JavaScript strings and CodeMirror positions count UTF-16 code units. `bridge.Highlight` converts spans before returning them, so a query containing non-ASCII text decorates the right characters.

## Building it

`website/scripts/build-wasm.sh` runs as part of `npm run build` and compiles with:

```bash
GOOS=js GOARCH=wasm go build -trimpath -o "$OUT_DIR/gosqlx.wasm" ./wasm/
```

It then copies `wasm_exec.js` from the same Go installation, with a comment that it "must come from the same toolchain that compiled the binary". That file is the JavaScript half of the Go runtime and ships with each Go release, so taking both from one toolchain avoids pairing a binary with a mismatched loader. The script also regenerates the homepage's sample AST with `website/scripts/gen-sample-ast`, so the static demo is produced by the parser that ships.

Vercel's build image has no Go toolchain. The script handles that by downloading a pinned Go release (1.26.9 at the time of writing), checking its SHA-256, and caching it under `node_modules/.cache` so later builds reuse it. Locally, if `go` is missing, the script skips the build with a warning and the playground will not load. `--if-missing` skips the build when a binary already exists, which keeps the dev server start fast.

## How big is it

Measured with Go 1.27.4 on arm64 macOS at v1.19.0, the playground binary from the command above is about 16.40 million bytes (16,403,917; the last digits move with build metadata). `scripts/perf/size-budget.sh` builds the same target without `-trimpath` and reports 16,429,461 bytes, and 4,001,447 bytes after `gzip -9`. The same script reports the CLI at 14,904,690 bytes and the C-shared library at 9,187,442. v1.18.2 measured 13,682,626 bytes (3,362,214 gzipped) with the same script and toolchain. These are measurements from one machine and toolchain; your numbers will differ by a few percent.

Sixteen megabytes is large for a web page, and the parser is not the only cause. The Go runtime comes along, and the bridge also pulls in the formatter, linter, transpiler and security scanner; since v1.19.0 the bridge writes its responses with typed encoders, so the `encoding/json` engine is left out (CI checks that). Stripping DWARF and the symbol table with `-ldflags="-s -w"` brought the same build to about 16.04 million bytes, so most of the size is code and data, not debug information. The website does not use that flag.

The size script has a `--check` mode with `WASM_MAX_BYTES`, `DYLIB_MAX_BYTES` and `CLI_MAX_BYTES` environment variables. A budget that is unset is skipped, and nothing in the repository sets one yet, so today the script reports sizes and `task bench:interop` prints them, but nothing fails a build for growing. If you want a hard limit, the hook exists.

The repository has no TinyGo build, documentation or benchmark. TinyGo is known for smaller modules but supports only part of the standard library; whether this code builds with it is untested here. The project ships the standard toolchain and pays for it in bytes.

## Why a Web Worker

Loading the module on the main thread would block the page. `public/gosqlx-worker.js` exists to avoid that. Its header comment says Go's runtime start-up and each call can take tens to hundreds of milliseconds on slow devices, and the worker keeps that work off the thread that handles typing and scrolling.

When the playground mounts, `WasmLoader.tsx` downloads the binary on the main thread and updates the progress bar. This keeps the browser from downloading the binary when it prefetches a link to the playground. It then transfers the `ArrayBuffer` to the worker, which calls `importScripts("/wasm/wasm_exec.js")`, instantiates the module and runs it. Because `main` never returns, the worker polls until `gosqlxParse` appears on `self`, with a 15 second timeout, and replies with the list of registered functions.

Every call after that is a message `{type: "call", id, fn, args}` and a reply carrying the result string and the call's duration in microseconds. The loader keeps a map of pending ids and exposes each export as an async method, `api.parse(sql, dialect)` and so on. Two consequences follow. A call to a function the binary does not export rejects with a clear message instead of throwing a `TypeError`. And since the worker is single threaded, replies come back in the order requested. `Playground.tsx` builds on that: it computes only the active tab plus lint, and drops results for input that has changed in the meantime.

The loader uses JavaScript's `JSON.parse` once on each result string. For parse results it checks the v1 document header before passing the object to the AST tab; both `parse` and `parseTimed` request v1. Copying the AST exports that document, including its version and node labels.

The cost of the worker is that every call is asynchronous and the SQL and JSON are copied between threads. For editor-sized input that copy is small next to the parse.

## Caching without pinning a stale binary

The binary is served from a fixed, unversioned URL, `/wasm/gosqlx.wasm`. A long-lived cache header would keep visitors on an old parser after a deploy, and a `wasm_exec.js` that no longer matches it. So `next.config.ts` sets `Cache-Control: public, max-age=0, must-revalidate` on `/wasm/*`. The browser revalidates with the ETag and usually gets a cheap 304.

`public/wasm-sw.js` adds offline use. It is network-first: it fetches with `cache: 'no-cache'`, stores each good response in a `gosqlx-wasm-v3` cache, and serves the stored copy only if the network fails. Old `gosqlx-wasm-*` caches are deleted on activation. Online visitors always get the current parser, at the cost of one revalidation request per visit.

The homepage mini playground calls `useWasm` with a `wasmRequested` flag that starts false, so the download waits until it is requested.

## Measuring the result

The bridge has benchmarks, `BenchmarkWASMBridge`, over three fixed queries (small, medium and a large one with 120 columns and 80 predicates). Natively they run with `go test -bench WASMBridge ./wasm/internal/bridge`. For the real engine, `scripts/perf/wasm-bench.sh` runs them with `GOOS=js GOARCH=wasm` under Node using the runner shipped in the Go toolchain, and it refuses to run on a Node major other than the pinned 24 unless you override it. This post quotes no timings: they depend on the browser's WebAssembly tier-up, and the script's own notes warn that very short runs mostly measure load noise. For native parser numbers, see [Parsing SQL in Go: benchmark methodology and results](/blog/parsing-sql-in-go-benchmarks/).

## What this design does not do

It does not shrink the download, it uses a single worker thread, and the parser is one all-or-nothing module. Splitting it by feature would need separate builds and a second loader. Since the parse, lint and format views share the same machinery, one binary and one worker is the simpler trade. If you want to see why the parser itself is cheap enough to run in a browser tab, read [Inside a zero-copy SQL tokenizer in Go](/blog/zero-copy-sql-tokenizer-in-go/), and to try the result, open the [playground](/playground/).
