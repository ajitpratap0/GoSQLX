#!/usr/bin/env bash
# pgo-refresh.sh - regenerate the profile-guided optimisation (PGO) profile
# that `go build` applies to the gosqlx CLI and the gosqlx-mcp server.
#
# It CPU-profiles the wide gated suite (the lines of SUITE below) at -cpu 1
# with GOGC=off and the GOMEMLIMIT of scripts/perf/lib.sh, merges the profiles
# with `go tool pprof -proto`, and installs the result as two identical real
# files, cmd/gosqlx/default.pgo and cmd/gosqlx-mcp/default.pgo (module zips
# drop symlinks, so `go install ...@version` needs real files; a test in
# cmd/gosqlx-mcp keeps them byte-identical). `go build` picks them up through
# -pgo=auto; `go test` ignores them, so the perf gate is unaffected.
#
# A narrow profile does not generalise: one built from BenchmarkParseE2E only
# sped up ParseE2E by 3-6% but left ParseRW, LintRW and ScanSQLRW unchanged,
# while this suite gave about -5% geomean over all of them.
#
# Run it on Linux: `task pgo:refresh`, or the pgo-refresh workflow, which runs
# it on the CI runner and opens a PR. macOS delivers SIGPROF to threads parked
# in kevent/madvise, so darwin profiles overweight the runtime; the merge drops
# those frames, but Linux CI is the reference.
#
# Test binaries are built with -trimpath (and -pgo=off, so the profile does not
# depend on the previous one): no developer or toolchain paths end up in the
# committed profile. The script fails if the merged profile contains one.
#
# Usage: scripts/perf/pgo-refresh.sh [-o DIR] [-p FILE]
#   -o DIR   keep the test binaries and raw profiles in DIR (default: a
#            temporary directory, removed on exit)
#   -p FILE  write the merged profile to FILE instead of installing it in
#            cmd/gosqlx and cmd/gosqlx-mcp (for A/B measurements)
# Environment: PERF_GOMEMLIMIT (see scripts/perf/lib.sh).
set -euo pipefail

# shellcheck source=scripts/perf/lib.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
perf_check_gomemlimit || exit 2
gcoff_env=()
while IFS= read -r kv; do gcoff_env+=("$kv"); done < <(perf_gcoff_env)

# SUITE: <package> <benchtime> <benchmark regex>, one profile per line. The
# benchtime weights the line in the merged profile: the real-world buckets
# (ParseRW, LintRW, ScanSQLRW) carry the most weight, because they are what
# the shipped binaries spend their time on.
SUITE=$(
	cat <<'EOF'
./pkg/gosqlx           2s ^BenchmarkParseRW$/^[a-z]+$/^medium$
./pkg/linter           3s ^BenchmarkLintRW$
./pkg/sql/security     2s ^BenchmarkScanSQLRW$
./pkg/gosqlx           1s ^BenchmarkParseE2E$
./pkg/gosqlx           1s ^BenchmarkParseFresh$/^(simple_select|join|complex|insert|update|delete)$
./pkg/transform        1s ^BenchmarkTransformParse$/^(simple_select|join|complex)$
./pkg/fingerprint      1s ^BenchmarkNormalize$/^(simple_select|join|complex)$
./wasm/internal/bridge 1s ^BenchmarkWASMBridge$/^(parse|lint)$/^(small|medium|large)$
./pkg/gosqlx           1s ^BenchmarkParseError$/^(syntax_mid|syntax_end|tokenize|long_prefix)$/^(parse|validate)$
EOF
)

# Frames that macOS SIGPROF delivery charges to idle threads; see above.
IGNORE='runtime.kevent|runtime.madvise'

keep="" dest=""
while getopts ":o:p:h" opt; do
	case $opt in
		o) keep=$OPTARG ;;
		p) dest=$OPTARG ;;
		h) sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 0 ;;
		*) echo "pgo-refresh.sh: bad option (see -h)" >&2; exit 2 ;;
	esac
done

root=$(git rev-parse --show-toplevel)
if [ -n "$keep" ]; then
	mkdir -p "$keep"
	work=$(cd "$keep" && pwd)
else
	work=$(mktemp -d "${TMPDIR:-/tmp}/gosqlx-pgo.XXXXXX")
	trap '/bin/rm -rf "${work:?}"' EXIT
fi
mkdir -p "$work/bin" "$work/prof"

export CGO_ENABLED=0
slug() { printf '%s\n' "${1#./}" | tr / _; }

# Build each package's test binary once.
for pkg in $(printf '%s\n' "$SUITE" | awk '{ print $1 }' | sort -u); do
	echo "pgo-refresh.sh: building $pkg" >&2
	(cd "$root" && go test -c -trimpath -pgo=off -o "$work/bin/$(slug "$pkg").test" "$pkg")
done

i=0
while read -r pkg bt re; do
	i=$((i + 1))
	echo "pgo-refresh.sh: [$i] $pkg $re ($bt)" >&2
	# Run from the package directory: benchmarks read testdata relative to it.
	(cd "$root/${pkg#./}" && env "${gcoff_env[@]}" GOMAXPROCS=1 "$work/bin/$(slug "$pkg").test" \
		-test.run '^$' -test.bench "$re" -test.benchtime "$bt" -test.cpu 1 \
		-test.cpuprofile "$work/prof/$i.prof") >"$work/prof/$i.txt"
	grep -q '^Benchmark' "$work/prof/$i.txt" || {
		echo "pgo-refresh.sh: $pkg $re ran no benchmark" >&2
		exit 1
	}
done <<EOF
$SUITE
EOF

merged=$work/merged.pgo
go tool pprof -proto -ignore="$IGNORE" "$work"/prof/*.prof >"$merged" 2>"$work/merge.log" || {
	cat "$work/merge.log" >&2
	exit 1
}

# No developer, runner or toolchain path may end up in the committed profile.
leaks=$(gzip -dc "$merged" | LC_ALL=C grep -a -c -F -e /Users/ -e /home/ -e "$root" -e "$(go env GOROOT)" || true)
if [ "$leaks" != 0 ]; then
	echo "pgo-refresh.sh: merged profile contains $leaks absolute paths; was a test binary built without -trimpath?" >&2
	exit 1
fi

if [ -n "$dest" ]; then
	cp "$merged" "$dest"
	echo "pgo-refresh.sh: wrote $dest ($(wc -c <"$dest" | tr -d ' ') bytes)" >&2
	exit 0
fi
cp "$merged" "$root/cmd/gosqlx/default.pgo"
cp "$merged" "$root/cmd/gosqlx-mcp/default.pgo"
echo "pgo-refresh.sh: wrote cmd/gosqlx/default.pgo and cmd/gosqlx-mcp/default.pgo ($(wc -c <"$merged" | tr -d ' ') bytes)." >&2
echo "pgo-refresh.sh: verify with 'go version -m' on a built binary and an A/B with and without -pgo before committing." >&2
