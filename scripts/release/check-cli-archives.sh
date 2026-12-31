#!/usr/bin/env bash
# Checks the gosqlx CLI archives GoReleaser wrote: one for each of the six
# platforms, listed in checksums.txt with the right hash, holding a binary for
# that platform that was built with the PGO profile. Runs the binary of the
# host platform.
#
# Usage: check-cli-archives.sh [dist-dir]
set -euo pipefail

dist=${1:-dist}
sums="$dist/checksums.txt"
[[ -f $sums ]] || { echo "error: $sums not found" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() { echo "error: $*" >&2; exit 1; }

host="$(go env GOHOSTOS)/$(go env GOHOSTARCH)"
versions=()
for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${platform%/*} arch=${platform#*/}
  ext=tar.gz bin=gosqlx
  [[ $os == windows ]] && ext=zip bin=gosqlx.exe

  shopt -s nullglob
  # [0-9] keeps gosqlx_tools_* out.
  found=("$dist"/gosqlx_[0-9]*_"${os}_${arch/amd64/x86_64}.$ext")
  shopt -u nullglob
  ((${#found[@]} == 1)) || fail "$platform: expected one CLI archive, found ${#found[@]}"
  archive=${found[0]} name=$(basename "${found[0]}")

  want=$(awk -v n="$name" '$2 == n { print $1 }' "$sums")
  [[ -n $want ]] || fail "$name is not in checksums.txt"
  [[ $(sha256sum "$archive" | awk '{ print $1 }') == "$want" ]] || fail "$name does not match checksums.txt"

  out="$work/$os-$arch"
  mkdir "$out"
  if [[ $ext == zip ]]; then unzip -q "$archive" -d "$out"; else tar -xzf "$archive" -C "$out"; fi
  for f in "$bin" LICENSE NOTICE README.md; do
    [[ -f $out/$f ]] || fail "$name has no $f"
  done

  info=$(go version -m "$out/$bin")
  for setting in "GOOS=$os" "GOARCH=$arch" "CGO_ENABLED=0"; do
    grep -qE "^[[:space:]]+build[[:space:]]+$setting\$" <<<"$info" || fail "$name: binary was not built with $setting"
  done
  grep -qE '^[[:space:]]+build[[:space:]]+-pgo=' <<<"$info" || fail "$name: binary was built without cmd/gosqlx/default.pgo"

  version=${name#gosqlx_}
  version=${version%"_${os}_${arch/amd64/x86_64}.$ext"}
  versions+=("$version")
  if [[ $platform == "$host" ]]; then
    got=$("$out/$bin" --version)
    [[ $got == *" $version" ]] || fail "$name: --version printed '$got', expected version $version"
    "$out/$bin" validate "SELECT 1" >/dev/null || fail "$name: validate failed"
    echo "ran $name: $got"
  fi
  echo "ok  $name"
done

[[ $(printf '%s\n' "${versions[@]}" | sort -u | wc -l) -eq 1 ]] || fail "archives have different versions: ${versions[*]}"
