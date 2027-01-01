#!/usr/bin/env bash
# Run one shard of the race-enabled test suite (`task test:race` split N ways).
#
# Usage: scripts/race-shard.sh SHARD SHARDS
#        scripts/race-shard.sh --plan SHARDS   (print every shard's packages)
#
# A single `go test -race ./...` on a 4-vCPU CI runner runs the heavy race
# packages side by side and starves each one; their wall time then swings
# with the runner and crosses the per-package -timeout. Sharding keeps the
# same packages, flags and timeout as `task test:race`; only the concurrency
# between packages changes. pkg/cbinding stays excluded (CGO job).
#
# Packages are dealt by known cost (longest processing time first): each
# package, heaviest first, goes to the shard with the least cost so far, so
# every shard carries about the same race-test work. Round-robin by name put
# pkg/transpiler, pkg/schema/mysql, pkg/sql/ast and pkg/fingerprint on one
# shard, where transpiler hit the 120s limit. Unlisted packages cost 1.
#
# A package in $parts is dealt as that many parts. Each part runs every n-th
# top-level test, so a package near the limit gets several runs, on
# different runners, and every test still runs exactly once.
set -euo pipefail

plan=
if [[ ${1-} == --plan ]]; then
	plan=1
	shift
	set -- 0 "${1:?shard count}"
fi
shard=${1:?shard index (0-based)}
shards=${2:?shard count}
if ! [[ $shard =~ ^[0-9]+$ && $shards =~ ^[1-9][0-9]*$ ]] || ((shard >= shards)); then
	echo "race-shard: need 0 <= SHARD < SHARDS, got $shard/$shards" >&2
	exit 2
fi

# Cost of each package's race run: max(CPU, wall) seconds of
# `go test -race -count=1` alone on an Apple M-series laptop, Dec 2026 (a
# 4-vCPU CI runner takes about 4x as long). CPU counts because a shard's
# packages share 4 cores; wall counts for container- and sleep-bound
# packages. Re-measure when a package's race time changes materially.
costs='
pkg/sql/parser       32
pkg/transpiler       39
pkg/sql/tokenizer    33
cmd/gosqlx/cmd       31
internal/astjson     31
pkg/sql/security     31
pkg/fingerprint      23
pkg/highlight        21
pkg/linter           20
wasm/internal/bridge 20
pkg/schema/postgres  18
pkg/formatter        17
pkg/sql/ast          15
scripts/perf/gate    14
pkg/lsp              13
pkg/gosqlx           12
pkg/schema/mysql     11
pkg/transform        7
internal/scaletest   5
internal/stackgrow   4
pkg/mcp              4
internal/tokclass    3
'

# Packages whose whole race run comes near the 120s limit on a slow CI runner
# (cmd/gosqlx/cmd took 77 to over 120s there, pkg/formatter 78 to over 120s,
# pkg/sql/parser 108 to over 120s), and how many parts to run.
parts='
cmd/gosqlx/cmd 2
pkg/formatter  2
pkg/sql/parser 2
'

mod=$(go list -m)
all=$(go list ./... | grep -v /cbinding)

# Deal the packages: sort by cost (descending, then name), then give each to
# the least-loaded shard (lowest index on ties). Deterministic for a given
# package list, so every shard job computes the same partition. Part i of n
# of a package is written PACKAGE#i/n.
assign=$(
	awk -v mod="$mod/" '
		FILENAME == ARGV[1] { if (NF == 2) cost[$1] = $2; next }
		FILENAME == ARGV[2] { if (NF == 2) parts[$1] = $2; next }
		{
			rel = $0; sub("^" mod, "", rel)
			if (rel == $0 && $0 == substr(mod, 1, length(mod) - 1)) rel = "."
			c = (rel in cost) ? cost[rel] : 1
			if (rel in parts) {
				n = parts[rel]
				for (i = 0; i < n; i++) printf "%s %s#%d/%d\n", c / n, $0, i, n
			} else printf "%s %s\n", c, $0
		}
	' <(printf '%s\n' "$costs") <(printf '%s\n' "$parts") <(printf '%s\n' "$all") |
		sort -k1,1nr -k2,2 |
		awk -v shards="$shards" '
			{
				best = 0
				for (s = 1; s < shards; s++) if (load[s] < load[best]) best = s
				load[best] += $1
				print best, $1, $2
			}
		'
)

if [[ -n $plan ]]; then
	for ((s = 0; s < shards; s++)); do
		awk -v s="$s" -v mod="$mod/" '$1 == s { n++; t += $2; if ($3 "/" == mod) $3 = "."; sub(mod, "", $3); l = l " " $3 "(" $2 ")" } END { printf "shard %d: cost %d, %d packages:%s\n", s, t, n, l }' <<<"$assign"
	done
	exit 0
fi

whole=()
split=()
while read -r s _ p; do
	[[ $s == "$shard" ]] || continue
	if [[ $p == *#* ]]; then split+=("$p"); else whole+=("$p"); fi
done <<<"$assign"
if ((${#whole[@]} + ${#split[@]} == 0)); then
	echo "race-shard $shard/$shards: no packages"
	exit 0
fi

echo "race-shard $shard/$shards: ${#whole[@]} whole packages and ${#split[@]} parts, of $(wc -l <<<"$all" | tr -d ' ') packages"
export CGO_ENABLED=1
status=0
if ((${#whole[@]})); then
	go test -race -timeout 120s "${whole[@]}" || status=1
fi
for p in ${split[@]+"${split[@]}"}; do
	pkg=${p%#*}
	part=${p##*#}
	names=$(go test -race -list . "$pkg" | grep -E '^(Test|Example|Fuzz)')
	run=$(awk -v i="${part%/*}" -v n="${part#*/}" '(NR - 1) % n == i { r = r (r == "" ? "" : "|") $1 } END { print r }' <<<"$names")
	if [[ -z $run ]]; then
		echo "race-shard: no tests in part $part of $pkg" >&2
		exit 1
	fi
	echo "race-shard: $pkg, part $part ($(tr -cd '|' <<<"$run" | wc -c | awk '{ print $1 + 1 }') of $(wc -l <<<"$names" | tr -d ' ') tests)"
	go test -race -timeout 120s -run "^($run)\$" "$pkg" || status=1
done
exit "$status"
