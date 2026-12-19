#!/usr/bin/env bash
# Report the size of the shipped binaries: the playground WASM, the C-shared
# library behind the Python wheel, the CLI and the MCP server.
#
# Usage: scripts/perf/size-budget.sh [--json] [--check]
#   --json   print one JSON object instead of a table
#   --check  exit 1 when a size exceeds its budget (env WASM_MAX_BYTES,
#            DYLIB_MAX_BYTES, CLI_MAX_BYTES, MCP_MAX_BYTES; a budget that is
#            unset is skipped) or the PGO policy is broken (below)
# Binaries are built into a temp dir and removed on exit, the way they ship:
#   wasm      -pgo=off, like website/scripts/build-wasm.sh (PGO would add 5.6%
#             to the gzipped download); plus its gzip size (what a CDN without
#             brotli ships)
#   c-shared  -pgo=cmd/gosqlx/default.pgo, like .github/workflows/pygosqlx-release.yml
#   cli, mcp  plain `go build`, which applies cmd/<binary>/default.pgo itself
# PGO policy (--check): wasm/default.pgo must not exist (it would silently put
# PGO into every plain `go build ./wasm/`), and when cmd/gosqlx/default.pgo
# exists the CLI and MCP builds must report a -pgo setting in their build info.
set -euo pipefail

json=0
check=0
for arg in "$@"; do
  case "$arg" in
    --json) json=1 ;;
    --check) check=1 ;;
    -h | --help) sed -n '2,19p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

size_of() { wc -c <"$1" | tr -d ' '; }
# pgo_of prints the -pgo build setting of a Go binary, or "off".
pgo_of() {
  local p
  p="$(go version -m "$1" | awk '$1 == "build" && $2 ~ /^-pgo=/ { sub(/^-pgo=/, "", $2); print $2 }')"
  printf '%s\n' "${p:-off}"
}

GOOS=js GOARCH=wasm go build -pgo=off -o "$tmp/gosqlx.wasm" ./wasm/
wasm_bytes="$(size_of "$tmp/gosqlx.wasm")"
wasm_gzip_bytes="$(gzip -9 -c "$tmp/gosqlx.wasm" | wc -c | tr -d ' ')"

profile="$root/cmd/gosqlx/default.pgo"
dylib_pgo=()
[ -f "$profile" ] && dylib_pgo=(-pgo="$profile")
CGO_ENABLED=1 go build ${dylib_pgo[@]+"${dylib_pgo[@]}"} -buildmode=c-shared -o "$tmp/libgosqlx.so" ./pkg/cbinding/
dylib_bytes="$(size_of "$tmp/libgosqlx.so")"

go build -o "$tmp/gosqlx" ./cmd/gosqlx
cli_bytes="$(size_of "$tmp/gosqlx")"
cli_pgo="$(pgo_of "$tmp/gosqlx")"

go build -o "$tmp/gosqlx-mcp" ./cmd/gosqlx-mcp
mcp_bytes="$(size_of "$tmp/gosqlx-mcp")"
mcp_pgo="$(pgo_of "$tmp/gosqlx-mcp")"

pgo_flag() { [ "$1" = off ] && echo false || echo true; }
if [ "$json" -eq 1 ]; then
  printf '{"wasm_bytes":%s,"wasm_gzip_bytes":%s,"dylib_bytes":%s,"cli_bytes":%s,"mcp_bytes":%s,"cli_pgo":%s,"mcp_pgo":%s}\n' \
    "$wasm_bytes" "$wasm_gzip_bytes" "$dylib_bytes" "$cli_bytes" "$mcp_bytes" \
    "$(pgo_flag "$cli_pgo")" "$(pgo_flag "$mcp_pgo")"
else
  printf '%-14s %12s  %s\n' artifact bytes pgo
  printf '%-14s %12s  %s\n' wasm "$wasm_bytes" off
  printf '%-14s %12s\n' wasm-gzip "$wasm_gzip_bytes"
  printf '%-14s %12s  %s\n' c-shared "$dylib_bytes" "$([ ${#dylib_pgo[@]} -gt 0 ] && echo on || echo off)"
  printf '%-14s %12s  %s\n' cli "$cli_bytes" "$([ "$cli_pgo" = off ] && echo off || echo on)"
  printf '%-14s %12s  %s\n' mcp "$mcp_bytes" "$([ "$mcp_pgo" = off ] && echo off || echo on)"
fi

if [ "$check" -eq 1 ]; then
  rc=0
  over() { # name actual max
    if [ -n "$3" ] && [ "$2" -gt "$3" ]; then
      echo "over budget: $1 is $2 bytes, budget $3" >&2
      rc=1
    fi
  }
  over wasm "$wasm_bytes" "${WASM_MAX_BYTES:-}"
  over c-shared "$dylib_bytes" "${DYLIB_MAX_BYTES:-}"
  over cli "$cli_bytes" "${CLI_MAX_BYTES:-}"
  over mcp "$mcp_bytes" "${MCP_MAX_BYTES:-}"
  if [ -e wasm/default.pgo ]; then
    echo "pgo policy: wasm/default.pgo exists; the playground WASM ships without PGO (+5.6% gzip)" >&2
    rc=1
  fi
  if [ -f "$profile" ]; then
    for b in "cli:$cli_pgo" "mcp:$mcp_pgo"; do
      if [ "${b#*:}" = off ]; then
        echo "pgo policy: the ${b%%:*} build has no -pgo setting; is its cmd/*/default.pgo missing?" >&2
        rc=1
      fi
    done
  fi
  exit "$rc"
fi
