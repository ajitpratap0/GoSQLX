#!/usr/bin/env bash
# Install a pinned Go toolchain inside a cibuildwheel manylinux container.
#
# Used as CIBW_BEFORE_ALL_LINUX by .github/workflows/pygosqlx-release.yml.
# The tarball is downloaded from go.dev and verified against the SHA-256
# pinned below before it is extracted. To bump Go, update GO_VERSION and both
# checksums from https://go.dev/dl/?mode=json (the "sha256" of the
# linux-amd64 and linux-arm64 "archive" files).
set -euo pipefail

GO_VERSION="1.26.12"
GO_SHA256_AMD64="625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f"
GO_SHA256_ARM64="f9d17b1a3568a74cf5ff519f43de64dd6b90460fb0fc875324b3df8aba991428"

case "$(uname -m)" in
  x86_64) arch=amd64; sha="$GO_SHA256_AMD64" ;;
  aarch64 | arm64) arch=arm64; sha="$GO_SHA256_ARM64" ;;
  *) echo "install-go-linux.sh: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

tarball="go${GO_VERSION}.linux-${arch}.tar.gz"
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

curl -fsSL --retry 3 --proto '=https' --tlsv1.2 \
  -o "$workdir/$tarball" "https://go.dev/dl/$tarball"
echo "$sha  $workdir/$tarball" | sha256sum -c -

rm -rf /usr/local/go
tar -C /usr/local -xzf "$workdir/$tarball"
/usr/local/go/bin/go version
