#!/usr/bin/env bash
# Builds the playground WASM (public/wasm/gosqlx.wasm + wasm_exec.js) from the
# Go sources in this repository, so every website build ships the current parser.
#
# Runs as part of `npm run build` (prebuild). On Vercel, whose build image has no
# Go toolchain, a pinned and checksum-verified Go release is downloaded into the
# build cache. Elsewhere the local `go` is used.
#
# Flags:
#   --if-missing  only build when public/wasm/gosqlx.wasm does not exist (predev)
set -euo pipefail

# Pinned toolchain for builds without Go (Vercel). Keep in step with CI's Go 1.27.x.
GO_VERSION="1.27.5"
GO_SHA256="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91" # linux-amd64

WEBSITE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$WEBSITE_DIR/.." && pwd)"
OUT_DIR="$WEBSITE_DIR/public/wasm"

if [[ ${1:-} == "--if-missing" && -f "$OUT_DIR/gosqlx.wasm" ]]; then
  exit 0
fi

if ! command -v go >/dev/null 2>&1; then
  if [[ -z ${VERCEL:-} ]]; then
    echo "build-wasm: Go is not installed; skipping WASM build (the playground will not load)." >&2
    echo "build-wasm: install Go ${GO_VERSION%.*}+ to build it locally." >&2
    exit 0
  fi
  # node_modules/.cache is restored between Vercel builds, so the toolchain and
  # Go build caches are reused instead of downloaded and rebuilt every time.
  CACHE_DIR="$WEBSITE_DIR/node_modules/.cache/gosqlx-go"
  GOROOT_DIR="$CACHE_DIR/go$GO_VERSION"
  if [[ ! -x "$GOROOT_DIR/bin/go" ]]; then
    echo "build-wasm: downloading Go $GO_VERSION"
    mkdir -p "$CACHE_DIR"
    tarball="$CACHE_DIR/go$GO_VERSION.tar.gz"
    curl -fsSL --retry 3 -o "$tarball" "https://go.dev/dl/go$GO_VERSION.linux-amd64.tar.gz"
    echo "$GO_SHA256  $tarball" | sha256sum -c --quiet -
    rm -rf "$GOROOT_DIR" "$CACHE_DIR/go"
    tar -xzf "$tarball" -C "$CACHE_DIR"
    mv "$CACHE_DIR/go" "$GOROOT_DIR"
    rm -f "$tarball"
  fi
  export PATH="$GOROOT_DIR/bin:$PATH"
  export GOCACHE="$CACHE_DIR/build" GOMODCACHE="$CACHE_DIR/mod"
  export GOTOOLCHAIN=local
fi

echo "build-wasm: building with $(go version)"
mkdir -p "$OUT_DIR"
# -pgo=off: the CLI's PGO profile (cmd/gosqlx/default.pgo) speeds up the
# native WASM-bridge benchmarks by about 9-11%, but grows the gzipped download
# by 5.6%, which the playground does not accept. scripts/perf/size-budget.sh
# --check enforces it (no wasm/default.pgo may exist either).
(cd "$REPO_ROOT" && GOOS=js GOARCH=wasm go build -trimpath -pgo=off -o "$OUT_DIR/gosqlx.wasm" ./wasm/)

# wasm_exec.js must come from the same toolchain that compiled the binary.
goroot="$(go env GOROOT)"
rm -f "$OUT_DIR/wasm_exec.js"
for candidate in "$goroot/lib/wasm/wasm_exec.js" "$goroot/misc/wasm/wasm_exec.js"; do
  if [[ -f $candidate ]]; then
    cp "$candidate" "$OUT_DIR/wasm_exec.js"
    break
  fi
done
[[ -f "$OUT_DIR/wasm_exec.js" ]] || { echo "build-wasm: wasm_exec.js not found in $goroot" >&2; exit 1; }

echo "build-wasm: wrote $OUT_DIR/gosqlx.wasm ($(wc -c <"$OUT_DIR/gosqlx.wasm" | tr -d ' ') bytes)"

# Precompute the homepage demo's sample AST with the same parser (see MiniPlayground).
(cd "$REPO_ROOT" && go run ./website/scripts/gen-sample-ast \
  website/src/components/home/sample.sql website/src/generated/sample-ast.json)
echo "build-wasm: regenerated src/generated/sample-ast.json"

# Tokens, AST and translations behind the homepage's animated demos.
# Captured first, so a failed run stops the build and leaves the file as it was.
home_demos="$(cd "$REPO_ROOT" && go run ./website/scripts/gen-home-demos)"
printf '%s\n' "$home_demos" >"$WEBSITE_DIR/src/generated/home-demos.json"
echo "build-wasm: regenerated src/generated/home-demos.json"

# What the extension's language server answers in the VS Code page's editor.
vscode_demo="$(cd "$REPO_ROOT" && go run ./website/scripts/gen-vscode-demo)"
printf '%s\n' "$vscode_demo" >"$WEBSITE_DIR/src/generated/vscode-demo.json"
echo "build-wasm: regenerated src/generated/vscode-demo.json"
# The answers to the playground's first query, from the build just made.
(cd "$WEBSITE_DIR" && node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON scripts/gen-playground-sample.mjs)
