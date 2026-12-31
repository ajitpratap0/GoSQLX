#!/usr/bin/env bash
# Prints the Homebrew formula for a published release. It installs the prebuilt
# CLI archives, with the hashes from the release's checksums.txt.
#
# Usage: homebrew-formula.sh vX.Y.Z [checksums.txt]
#
# Without a file, checksums.txt is downloaded from the GitHub release. Write the
# output to Formula/gosqlx.rb in the tap repository.
set -euo pipefail

usage() { echo "Usage: homebrew-formula.sh vX.Y.Z [checksums.txt]" >&2; exit 1; }
(($# == 1 || $# == 2)) || usage
tag=$1
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "error: '$tag' is not a stable vX.Y.Z tag" >&2; exit 1; }
version=${tag#v}
base="https://github.com/ajitpratap0/GoSQLX/releases/download/$tag"

if (($# == 2)); then
  sums=$(<"$2")
else
  sums=$(curl -fsSL "$base/checksums.txt")
fi

sha() {
  local hash
  hash=$(awk -v n="gosqlx_${version}_$1.tar.gz" '$2 == n { print $1 }' <<<"$sums")
  [[ $hash =~ ^[0-9a-f]{64}$ ]] || { echo "error: checksums.txt has no hash for gosqlx_${version}_$1.tar.gz" >&2; exit 1; }
  echo "$hash"
}
darwin_arm64=$(sha darwin_arm64)
darwin_x86_64=$(sha darwin_x86_64)
linux_arm64=$(sha linux_arm64)
linux_x86_64=$(sha linux_x86_64)

cat <<EOF
class Gosqlx < Formula
  desc "SQL parser, validator, formatter, linter and transpiler"
  homepage "https://gosqlx.dev"
  version "$version"
  license "Apache-2.0"

  on_macos do
    depends_on macos: :ventura

    on_arm do
      url "$base/gosqlx_${version}_darwin_arm64.tar.gz"
      sha256 "$darwin_arm64"
    end
    on_intel do
      url "$base/gosqlx_${version}_darwin_x86_64.tar.gz"
      sha256 "$darwin_x86_64"
    end
  end

  on_linux do
    on_arm do
      url "$base/gosqlx_${version}_linux_arm64.tar.gz"
      sha256 "$linux_arm64"
    end
    on_intel do
      url "$base/gosqlx_${version}_linux_x86_64.tar.gz"
      sha256 "$linux_x86_64"
    end
  end

  def install
    bin.install "gosqlx"
    generate_completions_from_executable(bin/"gosqlx", "completion")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/gosqlx --version")
    system bin/"gosqlx", "validate", "SELECT 1"
  end
end
EOF
