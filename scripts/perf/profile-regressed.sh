#!/usr/bin/env bash
# profile-regressed.sh - CPU profiles of the benchmarks a perf gate run found
# regressed, taken on the head test binaries that run already built. The
# perf-gate workflow runs it after a regression verdict so the artifact holds
# a profile next to the report; it is best effort and never changes the
# verdict (it exits 0 whenever it cannot profile).
#
# Usage: scripts/perf/profile-regressed.sh [-t BENCHTIME] [-n MAX] DIR
#   DIR   an ab.sh output directory kept with -o: status, regressed.tsv (from
#         the gate), suite.tsv, bin/head/L1/*.test
#   -t    -test.benchtime per profile (default 3s)
#   -n    profile at most MAX benchmarks (default 4, each run capped at 60s, so
#         the workflow step fits its 5 minutes), in regressed.tsv order
# Output: DIR/profile/<benchmark>.pprof, <benchmark>.top.txt (go tool pprof
# -top) and summary.md (one line per profile, for the job summary).
# The runs use the gate's primary configuration: GOGC=off with GOMEMLIMIT
# (scripts/perf/lib.sh), GOMAXPROCS=1, -test.cpu 1.
set -euo pipefail

# shellcheck source=scripts/perf/lib.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
gcoff_env=()
while IFS= read -r kv; do gcoff_env+=("$kv"); done < <(perf_gcoff_env)

benchtime=3s max=4
while getopts ":t:n:h" opt; do
	case $opt in
		t) benchtime=$OPTARG ;;
		n) max=$OPTARG ;;
		h) sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 0 ;;
		*) echo "profile-regressed.sh: bad option (see -h)" >&2; exit 2 ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || { echo "usage: profile-regressed.sh [-t BENCHTIME] [-n MAX] DIR" >&2; exit 2; }
case $max in '' | *[!0-9]*) echo "profile-regressed.sh: -n must be a number" >&2; exit 2 ;; esac
dir=$(cd "$1" && pwd)
note() { echo "profile-regressed.sh: $*" >&2; }

status=$(cat "$dir/status" 2>/dev/null || true)
if [ "$status" != regression ]; then
	note "verdict '${status:-none}', nothing to profile"
	exit 0
fi
if [ ! -s "$dir/regressed.tsv" ] || [ ! -f "$dir/suite.tsv" ]; then
	note "no regressed benchmark with a known binary (regressed.tsv/suite.tsv missing or empty)"
	exit 0
fi
# ab.sh benchmarks a HEAD revision from src/head and the working tree
# otherwise; the binaries run from their package directory as in ab.sh.
tree=$dir/src/head
[ -d "$tree" ] || tree=$(git rev-parse --show-toplevel)

# Bound each run (GNU timeout; absent on stock macOS, where runs are local).
limit=()
if command -v timeout >/dev/null 2>&1; then limit=(timeout 60); fi

out=$dir/profile
mkdir -p "$out"
: >"$out/summary.md"
n=0
while IFS=$'\t' read -r name line re; do
	[ "$n" -lt "$max" ] || { note "profiled $max benchmarks; skipping the rest"; break; }
	pkg=$(awk -F '\t' -v l="$line" '$1 == l { print $2; exit }' "$dir/suite.tsv")
	if [ -z "$pkg" ]; then
		note "$name: suite line $line unknown"
		continue
	fi
	bin=$dir/bin/head/L1/$(printf '%s' "$pkg" | sed -e 's#^\./##' -e 's#/#_#g').test
	if [ ! -x "$bin" ]; then
		note "$name: no head binary $bin"
		continue
	fi
	slug=$(printf '%s' "${name#Benchmark}" | tr -c 'A-Za-z0-9._-' '_')
	if ! (cd "$tree/$pkg" && env "${gcoff_env[@]}" GOMAXPROCS=1 ${limit[@]+"${limit[@]}"} "$bin" \
		-test.run '^$' -test.bench "$re" -test.benchtime "$benchtime" -test.cpu 1 -test.benchmem \
		-test.cpuprofile "$out/$slug.pprof") </dev/null >"$out/$slug.bench.txt" 2>&1; then
		note "$name: profiling run failed (see profile/$slug.bench.txt)"
		continue
	fi
	go tool pprof -top -nodecount=40 "$bin" "$out/$slug.pprof" </dev/null >"$out/$slug.top.txt" 2>&1 ||
		note "$name: go tool pprof -top failed (see profile/$slug.top.txt)"
	echo "- \`${name#Benchmark}\` (head binary, gate primary metric config, $benchtime): \`profile/$slug.pprof\`, top functions in \`profile/$slug.top.txt\`" >>"$out/summary.md"
	n=$((n + 1))
done <"$dir/regressed.tsv"
note "wrote $n profile(s) to $out"
