---
title: "Calling a Go SQL parser from Python"
description: "How GoSQLX exposes its Go parser to Python: a cgo c-shared library, JSON across the C ABI, string ownership, ctypes loading and per-platform wheels."
date: 2026-12-06
tags: [go, python, cgo, ffi]
---

GoSQLX ships a Python package, `pygosqlx`, that calls the same Go parser the CLI uses. There is no Python reimplementation and no subprocess: the Go code is compiled into a shared library and loaded into the Python process.

This post describes how that boundary is built: the exported C functions in `pkg/cbinding`, who owns the memory, why results cross as JSON, and how the `python/` package finds and ships the library.

## A c-shared library with a flat C ABI

`pkg/cbinding` is a `package main` with an empty `main()`. That is what `-buildmode=c-shared` requires, and `pkg/cbinding/build.sh` runs exactly that with `CGO_ENABLED=1`. It picks the extension from `uname` and writes `libgosqlx.*` plus a generated `libgosqlx.h` to `python/pygosqlx/lib/` unless `OUTPUT_DIR` is set.

```bash
cd pkg/cbinding && bash build.sh
```

Each exported function carries a `//export` comment and uses only C types. The package documentation states the contract: functions take null-terminated UTF-8 strings and return a newly allocated C string holding JSON. The caller must free every returned string with `gosqlx_free`. This is the validate export, verbatim:

```go
//export gosqlx_validate
func gosqlx_validate(sql *C.char) (result *C.char) {
	defer recoverExport(&result, panicValidationJSON)
	checkExportPanic("gosqlx_validate")
	return validateJSON(C.GoString(sql), "")
}
```

The base set is `gosqlx_parse`, `gosqlx_validate`, `gosqlx_format`, `gosqlx_extract_tables`, `gosqlx_extract_columns`, `gosqlx_extract_functions` and `gosqlx_extract_metadata`, plus `gosqlx_version` and `gosqlx_free`. A second group, in `cbinding_ext.go`, adds a `_dialect` variant of each of the first seven (`parse`, `validate`, `format` and the four extractors), along with `gosqlx_lint`, `gosqlx_security_scan`, `gosqlx_transpile` and `gosqlx_dialects`.

The dialect is a second plain C string argument rather than an options struct. The package comment gives the reason: a dialect is the only option those functions take, so a second string keeps the ABI as small as it was. `gosqlx_lint` does have several options, so it takes an options JSON string instead. The original exports are documented as ABI-stable: new JSON fields use `omitempty`, so existing callers see the same bytes.

## Why JSON instead of structs

The parser returns a deep AST made of pooled Go nodes (see [sync.Pool for AST nodes without races](/blog/sync-pool-ast-nodes-without-races/)). Handing C or Python a pointer into that tree would break two Go rules at once. cgo does not allow C code to hold Go pointers beyond the call, and pooled nodes are reset and reused as soon as the Go side releases them.

So the binding never returns the AST. It parses, reduces the tree to what the caller asked for, and serialises that. `ParseResult` has `success`, `error`, `error_line`, `error_column`, `statement_count` and `statement_types`. `MetadataResult` has the table, column and function lists with schema-qualified variants. Everything the C side sees is a flat string.

The costs are real. Every call pays for JSON encoding in Go and decoding in the caller, and you cannot walk the tree from Python; for the AST, use the Go API. In exchange, every function is plain strings in and one JSON string out, with no struct layouts to mismatch, and any language with a C FFI can call it.

The repository ships a micro benchmark for the Python path, `python/benchmarks/bench_core.py`. Its own docstring says to compare relative deltas between commits rather than quote absolute numbers, so this post gives none. Measure the boundary on your own queries.

## Who frees what

Go's garbage collector cannot manage memory that C holds, so the library allocates results with `C.CString` or `C.CBytes`, which use C `malloc`, and expects the caller to hand them back. `gosqlx_free` calls `C.free`. Callers release results through the library's own function instead of guessing which allocator or C runtime is in play.

The version export shows why the rule must be uniform. Earlier releases returned a cached pointer from `gosqlx_version`, so a caller who followed the documented rule and freed it would get that already-freed pointer back on the next call, and free it again. The current code allocates a fresh string every time:

```go
//export gosqlx_version
func gosqlx_version() (result *C.char) {
	defer recoverExport(&result, "")
	checkExportPanic("gosqlx_version")
	return C.CString(VERSION)
}
```

The Python workflow `.github/workflows/python.yml` keeps a regression check for this. After building the library and installing the package, it runs:

```bash
python -c "import pygosqlx as p; a = p.version(); b = p.version(); assert a == b, (a, b); print('libgosqlx', a, 'pygosqlx', p.__version__)"
```

If the function ever returned a shared pointer again, the second call would hand back freed memory, and the job would fail or crash.

For the JSON results, `cbinding_json.go` keeps a `sync.Pool` of encoder scratch space. The encoder writes into a reusable buffer, and `encode` copies the bytes into C memory with `C.CBytes` before the buffer goes back to the pool. Buffers over 64 KiB are not returned to the pool.

## Panics must not cross the boundary

A Go panic that unwinds into C kills the host process. Every export therefore defers `recoverExport`. The recovery function swallows the panic and returns a fixed JSON string such as `{"valid":false,"error":"internal error"}`. The message is a constant on purpose: the source comment notes that panic values can contain internal paths or SQL input, which a caller should not receive. `gosqlx_version` returns NULL in that case since it has no JSON channel, and `gosqlx_free` has no return value at all.

On the Python side, `_call_and_decode` in `python/pygosqlx/core.py` treats a NULL pointer as an error and raises `GoSQLXError`. Everything else is a JSON object, and the error cases are fields in it.

## Loading with ctypes

`pygosqlx` uses `ctypes.CDLL`, not a compiled extension module. That means no Python headers at build time and no dependence on the CPython ABI.

The one detail that matters is the return type. If you declare `restype = c_char_p`, ctypes converts the result to `bytes` and the original pointer is gone, so you cannot free it. `core.py` declares every string-returning function as `c_void_p`, reads the text with `ctypes.string_at`, and frees the saved pointer in a `finally` block. Here is the same pattern on its own, against the real library:

```python
import ctypes, json

lib = ctypes.CDLL("python/pygosqlx/lib/libgosqlx.dylib")  # .so on Linux
lib.gosqlx_validate.argtypes = [ctypes.c_char_p]
lib.gosqlx_validate.restype = ctypes.c_void_p
lib.gosqlx_free.argtypes = [ctypes.c_void_p]
lib.gosqlx_free.restype = None

ptr = lib.gosqlx_validate(b"SELECT * FROM")
try:
    print(json.loads(ctypes.string_at(ptr).decode("utf-8")))
finally:
    lib.gosqlx_free(ptr)
```

On this input it prints a dictionary with `valid` set to `False`, `error_line` 1, `error_column` 14, and an error message starting `gosqlx: syntax error: Error E2002 at line 1, column 14: expected table name, got EOF`.

Library lookup checks the `GOSQLX_LIB_PATH` environment variable first, then `pygosqlx/lib/libgosqlx.<ext>` inside the package. The newer exports are bound with `_bind_optional`, which skips a missing symbol, so the original functions still work against an older library. Asking for `dialect=` on one raises `GoSQLXError`.

## The Python API

Above the ctypes layer, the package is plain functions returning dataclasses.

```python
import pygosqlx as p

print(p.version())                                   # 1.18.0
r = p.parse("SELECT id, name FROM users WHERE id = 1")
print(r.statement_count, r.statement_types)          # 1 ['SELECT']
print(p.extract_tables(
    "SELECT * FROM users u JOIN orders o ON u.id = o.user_id"))
# ['orders', 'users']

try:
    p.parse("SELECT FROM WHERE")
except p.ParseError as e:
    print(e.line, e.column)                          # 1 8

try:
    p.parse("SELECT 1", dialect="nosuch")
except p.UnsupportedDialectError as e:
    print(e.code)                                    # E4002
```

The results in the comments come from a library built from the repository at version 1.18.0. Parse failures raise `ParseError` with `line` and `column` taken from the JSON. An unknown dialect raises `UnsupportedDialectError`, which also subclasses `ValueError`, since it is a bad argument rather than bad SQL. `validate()` is the exception to raising: it returns a bool, and `validate_detailed()` returns the error fields without raising. `pygosqlx.dialects()` calls `gosqlx_dialects`, so the list matches the Go build.

## Threads and the GIL

Per the ctypes documentation, `ctypes.CDLL` releases the GIL for the duration of each foreign call, so Python threads can run parser calls in parallel. The Go side is built for concurrent callers: the pooled parser objects are owned by one call at a time. `python/tests/test_integration.py` has a `TestThreadSafety` class that parses concurrently from several threads. A local run of 2,000 parses of one query through an 8-thread `ThreadPoolExecutor` also returned `['SELECT']` every time.

One caveat: the Go runtime starts its own threads inside the Python process, so loading the library adds a runtime to your process, not just a function.

## Shipping wheels

A c-shared library is platform-specific, but it is not Python-specific. `python/setup.py` is a small shim that exists only to tag wheels `py3-none-<platform>`: one wheel per OS and architecture serves every supported Python version, because the library does not link against CPython. The shim also refuses to build a wheel if `pygosqlx/lib` has no `libgosqlx.*` file, unless `PYGOSQLX_ALLOW_MISSING_LIB=1` is set.

`.github/workflows/pygosqlx-release.yml` builds the wheels with cibuildwheel for Linux x86_64 and aarch64, macOS x86_64 and arm64, and Windows AMD64. Each platform runs `build.sh` (Windows runs `go build -buildmode=c-shared` directly) before packaging, then tests the installed wheel on CPython 3.10 through 3.14. Linux wheels go through `auditwheel repair` pinned to `manylinux_2_17`. The sdist job checks that the source archive contains no native binaries, and only a tag push publishes to PyPI, through trusted publishing.

Platforms without a wheel, such as musl-based Linux (skipped by `CIBW_SKIP`), build the library with `build.sh` and set `GOSQLX_LIB_PATH`.

## What to take from this

The design is conservative on purpose: strings in, JSON out, one free function, panics turned into constant error JSON. That costs serialisation work and hides the AST, and it buys an ABI other languages can call and that survives changes to the Go internals. If you expose your own Go library, the same checklist applies: never return Go pointers, document who frees each result and test it, and recover in every export.

The same engine powers the [SQL injection analysis](/blog/blocking-sql-injection-with-ast-analysis/) that `pygosqlx.security_scan` exposes. The source for everything above is in [`pkg/cbinding`](https://github.com/ajitpratap0/GoSQLX/tree/main/pkg/cbinding) and [`python/`](https://github.com/ajitpratap0/GoSQLX/tree/main/python).
