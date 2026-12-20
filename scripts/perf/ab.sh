#!/usr/bin/env bash
# ab.sh - interleaved A/B benchmark of two GoSQLX revisions, judged by the perf
# gate rules (scripts/perf/gate). It is what `task bench:ab`, `task bench:gate`
# and .github/workflows/perf-gate.yml run.
#
# Method (PLAN section 2.6, CRITIQUE items 1, 3 and 4):
#   - Base and head test binaries are built from source trees of the two
#     revisions with the same toolchain, in the same job.
#   - Primary metric: GOGC=off GOMAXPROCS=1 (-test.cpu 1), pinned to one CPU
#     with taskset when it exists. GC-free mutator time is low-variance and
#     ranks queries like the -cpu 4 headline does. GOMEMLIMIT (default 64MiB,
#     see scripts/perf/lib.sh) bounds the heap so the runs reuse pages instead
#     of paying first-touch page faults.
#   - Code-layout randomization: every arm is built as K test binaries per
#     package, linked with -ldflags=-randlayout=<seed> (the linker shuffles
#     the order of all Go functions). Base and head use the same K seeds;
#     round r runs layout r mod K, so each arm's samples span K layouts.
#     Where a function lands moves its timing by a few percent (alignment,
#     branch-predictor and cache aliasing), so a change that adds no work but
#     shifts the text can look like a regression in one fixed layout; the
#     gate compares per-layout medians instead, so a regression has to hold
#     across layouts. -k 0 turns this off (one default-layout binary per arm).
#   - Arms run interleaved, one -test.count 1 pass per arm per round, in
#     ABBA order (two arms) or rotating through every permutation (three).
#   - Optional A/A' control (-a): the base revision again, interleaved, built
#     with K further seeds disjoint from the shared set, so it measures the
#     layout variance the A/B comparison is exposed to (with -k 0: a second
#     run of the base binary).
#   - Optional secondary metric (-g): default GC, GOMAXPROCS=1, one round on
#     each of the first min(K, 10) layouts (with -k 0: -r rounds). It is
#     informational, so it gets a smaller share of the time budget.
#   - Optional GC split (-M): the secondary default-GC metric over every
#     round, and the GOGC=off arms with GOMEMLIMIT 1GiB (PERF_GCSPLIT_GOMEMLIMIT;
#     PERF_GOMEMLIMIT still wins) so no collection runs inside a benchmark.
#     The report gains a table of both medians per arm and their difference,
#     the GC cost per op: heap kept live at package init (GC roots) moves only
#     the GC cost, a code change moves the GOGC=off time.
#   - Optional instruction counts (-i): cmd/perfdriver under `perf stat`,
#     else cachegrind, else macOS `/usr/bin/time -l`, at two iteration counts;
#     the difference divided by the extra iterations is instructions/op.
#   - allocs/op and B/op come from the primary runs. GOMEMLIMIT lets the
#     collector (and with it sync.Pool drains) run about once per limit's
#     worth of allocation, so allocs/op is exact for the gated suite
#     (identical in every A/A and PR run so far) but not for large-input or
#     low-N benchmarks (ParseRW/*/large, Handler_LargeDocument,
#     *SustainedLoad*); docs/PERFORMANCE_METHODOLOGY.md covers this caveat.
#   - env.txt and the report name the CPU model: hosted runners differ from
#     job to job, so only the in-job base/head ratios are reported.
#
# Usage: scripts/perf/ab.sh [options] BASE [HEAD]
#   BASE        git revision of the baseline
#   HEAD        git revision of the candidate; default: the working tree,
#               uncommitted changes included
# Options:
#   -o DIR      output directory (default: a new temporary directory)
#   -r N        interleaved rounds (default 20; at least -k)
#   -t DUR      -test.benchtime of each benchmark run (default 100ms)
#   -k K        randomized code layouts per arm (default 20; 0: no randomization)
#   -B SECS     adaptive-layout budget in seconds (default 0; -G: 600)
#   -E SECS     stop starting extension work after this many seconds (0: no limit)
#   -K KMAX     maximum layouts per arm after extension (default 200; -k..999)
#   -S SEED     layout seeds are SEED+1..SEED+K (base, head) and
#               SEED+K+1..SEED+2K (A/A'); default: random, recorded in env.txt
#   -s FILE     suite file (default scripts/perf/gate-suite.txt)
#   -b PKG=RE   run this package/regex instead of the suite (repeatable)
#   -a          add the A/A' control arm
#   -g          add the secondary (default GC) metric
#   -i          measure instructions/op with cmd/perfdriver
#   -M          GC split: report default-GC and GOGC=off (GOMEMLIMIT 1GiB) medians
#               and the GC cost per op of every benchmark (implies -g, every round)
#   -G          gate mode: -a -g -i, and when the A/A' is noisy re-link every arm
#               with fresh layout seeds and re-measure once
#   -e          enforce: exit 1 on a regression (default: report only)
#   -A          the regression is accepted (perf-regression-accepted label)
#   -T TITLE    report-only comparison (not a gate): heading "TITLE: VERDICT
#               (report only, not a gate verdict)"; exclusive with -e
#   -h          show this help
# Environment:
#   PIN_CPU     CPU for taskset (default: the last online CPU; "none" disables pinning)
#   BENCHSTAT   benchstat command (default: benchstat on PATH, else the pinned version via go run)
#   IR_SAMPLES  samples per perfdriver case, the gate takes the minimum count at each length (default 5, every backend)
#   PERF_GOMEMLIMIT  GOMEMLIMIT of the GOGC=off runs (default 64MiB, with -M 1GiB;
#               "off" unsets it; otherwise digits with an optional B/KiB/MiB/GiB/TiB suffix)
#   PERF_GCSPLIT_GOMEMLIMIT  the -M default (1GiB) when PERF_GOMEMLIMIT is unset
#
# Output: DIR/report.md (also printed), DIR/status (pass, regression,
# inconclusive), DIR/raw/*.txt (raw benchmark output, each binary's results
# preceded by a "layout: <seed>" line), DIR/env.txt, DIR/suite.tsv (suite line,
# package, regex) and DIR/regressed.tsv (the regressed benchmarks).
# Exit codes: 0 done (any verdict unless -e), 1 regression with -e,
#             2 usage, 3 build or measurement failure.
set -euo pipefail
ab_t0=$(date +%s)

BENCHSTAT_VERSION=v0.0.0-20260908200009-22c9c6c9d4da

# shellcheck source=scripts/perf/lib.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
gcoff_env=()
while IFS= read -r kv; do gcoff_env+=("$kv"); done < <(perf_gcoff_env)
memlimit=$(perf_gomemlimit)

usage() { sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; }
die() { echo "ab.sh: $1" >&2; exit "${2:-3}"; }
log() { echo "ab.sh: $*" >&2; }

out="" rounds=20 benchtime=100ms layouts=20 seed0="" suite="" aa=0 sec=0 ir=0 gate=0 enforce=0 accepted=0 title="" gcsplit=0
budget=0 budget_given=0 ext_deadline=0 kmax=200
ext_status=off ext_stages=0 ext_seconds=0 ext_j=0 ext_count=0 ext_k=0 ext_warmups=0
ext_clause="" final_flags=() ext_dirs=()
adhoc=()
while getopts ":o:r:t:k:B:E:K:S:s:b:T:agiMGeAh" opt; do
	case $opt in
		o) out=$OPTARG ;;
		r) rounds=$OPTARG ;;
		t) benchtime=$OPTARG ;;
		k) layouts=$OPTARG ;;
		B) budget=$OPTARG budget_given=1 ;;
		E) ext_deadline=$OPTARG ;;
		K) kmax=$OPTARG ;;
		S) seed0=$OPTARG ;;
		s) suite=$OPTARG ;;
		b) adhoc+=("$OPTARG") ;;
		a) aa=1 ;;
		g) sec=1 ;;
		i) ir=1 ;;
		M) gcsplit=1 sec=1 ;;
		G) gate=1 aa=1 sec=1 ir=1 ;;
		e) enforce=1 ;;
		A) accepted=1 ;;
		T) title=$OPTARG ;;
		h) usage; exit 0 ;;
		:) die "-$OPTARG needs a value" 2 ;;
		*) die "unknown option -$OPTARG (see -h)" 2 ;;
	esac
done
shift $((OPTIND - 1))
[ $# -ge 1 ] && [ $# -le 2 ] || { usage >&2; exit 2; }
# Numbers are checked as decimal digits and then read as base 10: bash
# arithmetic would take a leading 0 as octal ("08" fails, "010" is 8).
[ "$gate" -eq 0 ] || [ "$budget_given" -eq 1 ] || budget=600
case $budget in '' | *[!0-9]*) die "-B must be a non-negative integer, got '$budget'" 2 ;; esac
case $ext_deadline in '' | *[!0-9]*) die "-E must be a non-negative integer, got '$ext_deadline'" 2 ;; esac
case $kmax in '' | *[!0-9]*) die "-K must be an integer, got '$kmax'" 2 ;; esac
[ ${#budget} -le 9 ] && [ ${#ext_deadline} -le 9 ] && [ ${#kmax} -le 9 ] || die "-B, -E or -K is too large" 2
budget=$((10#$budget)) ext_deadline=$((10#$ext_deadline)) kmax=$((10#$kmax))
case $rounds in '' | *[!0-9]*) die "-r must be a positive integer, got '$rounds'" 2 ;; esac
case $layouts in '' | *[!0-9]*) die "-k must be a non-negative integer, got '$layouts'" 2 ;; esac
[ -n "$seed0" ] || seed0=$(((RANDOM << 15 | RANDOM) * 1000))
case $seed0 in *[!0-9]*) die "-S must be a non-negative integer, got '$seed0'" 2 ;; esac
[ ${#rounds} -le 9 ] && [ ${#layouts} -le 9 ] && [ ${#seed0} -le 15 ] || die "-r, -k or -S is too large" 2
rounds=$((10#$rounds)) layouts=$((10#$layouts)) seed0=$((10#$seed0))
[ "$kmax" -ge 2 ] && [ "$kmax" -ge "$layouts" ] && [ "$kmax" -le 999 ] || die "-K must be at least 2 and -k, and at most 999" 2
[ "$rounds" -gt 0 ] || die "-r must be a positive integer, got '$rounds'" 2
[ "$rounds" -ge "$layouts" ] || die "-r ($rounds) must be at least -k ($layouts): every layout needs a round" 2

# Layout seeds: base and head share seeds, the A/A' arm gets a disjoint set.
# -randlayout=0 means "no randomization", so seeds start at seed0+1. A
# re-measurement after a noisy A/A' (set_seeds with a later block) gets
# seeds disjoint from every earlier set.
set_seeds() { # first-seed-offset
	seed0=$1 seeds=() aa_seeds=()
	local j
	for ((j = 1; j <= layouts; j++)); do
		seeds+=($((seed0 + j)))
		aa_seeds+=($((seed0 + layouts + j)))
	done
	if [ "$layouts" -gt 0 ]; then
		layout_desc="$layouts randomized code layouts per arm (-randlayout seeds $((seed0 + 1))..$((seed0 + layouts)); A/A' $((seed0 + layouts + 1))..$((seed0 + 2 * layouts)))"
	else
		layout_desc="code layout not randomized"
	fi
}
set_seeds "$seed0"
nbin=$layouts # binaries per arm and package
[ "$nbin" -gt 0 ] || nbin=1
[ -z "$title" ] || [ $enforce -eq 0 ] || die "-T (report only) and -e are exclusive" 2
if [ $gcsplit -eq 1 ]; then
	PERF_GOMEMLIMIT=$(perf_gcsplit_gomemlimit)
	gcoff_env=()
	while IFS= read -r kv; do gcoff_env+=("$kv"); done < <(perf_gcoff_env)
	memlimit=$(perf_gomemlimit)
fi
perf_check_gomemlimit || exit 2

root=$(git rev-parse --show-toplevel)
base_ref=$1
head_ref=${2:-}
base_sha=$(git -C "$root" rev-parse --verify "$base_ref^{commit}") || die "unknown base revision '$base_ref'" 2
if [ -n "$head_ref" ]; then
	head_sha=$(git -C "$root" rev-parse --verify "$head_ref^{commit}") || die "unknown head revision '$head_ref'" 2
	head_label=$(git -C "$root" rev-parse --short=12 "$head_sha")
else
	head_sha=""
	head_label="$(git -C "$root" rev-parse --short=12 HEAD)"
	git -C "$root" diff --quiet HEAD -- || head_label="$head_label + working-tree changes"
fi
base_label=$(git -C "$root" rev-parse --short=12 "$base_sha")
suite=${suite:-$root/scripts/perf/gate-suite.txt}

# ---------------------------------------------------------------- suite ----
pkgs=() regexes=()
if [ ${#adhoc[@]} -gt 0 ]; then
	for spec in "${adhoc[@]}"; do
		case $spec in *=*) ;; *) die "-b wants PKG=REGEX, got '$spec'" 2 ;; esac
		pkgs+=("${spec%%=*}") regexes+=("${spec#*=}")
	done
else
	[ -f "$suite" ] || die "suite file $suite not found" 2
	while read -r pkg re rest; do
		case $pkg in '' | \#*) continue ;; esac
		[ -n "$re" ] && [ -z "$rest" ] || die "bad suite line: $pkg $re $rest" 2
		pkgs+=("$pkg") regexes+=("$re")
	done <"$suite"
fi
[ ${#pkgs[@]} -gt 0 ] || die "empty benchmark suite" 2

# ---------------------------------------------------------- source trees ---
out_given=0
[ -z "$out" ] || out_given=1
out=${out:-$(mktemp -d "${TMPDIR:-/tmp}/gosqlx-ab.XXXXXX")}
mkdir -p "$out"
out=$(cd "$out" && pwd)

# On any exit: stop build jobs still running (a failed build must not leave
# the others linking) and, when the caller did not choose the output
# directory, delete the test binaries and source trees (about 3 GB with 20
# layouts) but keep the report and raw results.
build_pids=()
cleanup() {
	local p
	for p in ${build_pids[@]+"${build_pids[@]}"}; do
		pkill -TERM -P "$p" 2>/dev/null || true
		kill -TERM "$p" 2>/dev/null || true
	done
	for p in ${build_pids[@]+"${build_pids[@]}"}; do wait "$p" 2>/dev/null || true; done
	build_pids=()
	for p in ${ext_dirs[@]+"${ext_dirs[@]}"}; do rm -rf "${p:?}"; done
	if [ "$out_given" -eq 0 ]; then
		rm -rf "${out:?}/bin" "${out:?}/src"
	fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
rm -rf "${out:?}/src" "${out:?}/bin" "${out:?}/raw" "${out:?}"/build-*.log "${out:?}/regressed.tsv" "${out:?}/profile"
mkdir -p "$out/src/base" "$out/bin/base" "$out/bin/head" "$out/bin/base2" "$out/raw"
log "output in $out"
# Suite line index -> package and regex, the "suite-line:" labels of the raw
# files (scripts/perf/profile-regressed.sh maps regressed.tsv through it).
for i in "${!pkgs[@]}"; do printf '%s\t%s\t%s\n' "$i" "${pkgs[$i]}" "${regexes[$i]}"; done >"$out/suite.tsv"

git -C "$root" archive --format=tar "$base_sha" | tar -x -C "$out/src/base"
base_tree=$out/src/base
if [ -n "$head_sha" ]; then
	mkdir -p "$out/src/head"
	git -C "$root" archive --format=tar "$head_sha" | tar -x -C "$out/src/head"
	head_tree=$out/src/head
else
	head_tree=$root
fi

# The instruction-count driver must be the same program in both arms, so the
# head's driver is copied over the base tree (only the library differs).
if [ $ir -eq 1 ] && [ -d "$head_tree/cmd/perfdriver" ]; then
	rm -rf "${base_tree:?}/cmd/perfdriver"
	mkdir -p "$base_tree/cmd/perfdriver"
	cp "$head_tree"/cmd/perfdriver/*.go "$base_tree/cmd/perfdriver/"
fi

slug() { printf '%s' "$1" | sed -e 's#^\./##' -e 's#/#_#g'; }

# ---------------------------------------------------------------- build ----
export CGO_ENABLED=0
# build_arm builds layout j (1-based) of an arm: one test binary per package
# in bin/ARM/Lj, linked with -randlayout=SEED (SEED 0: default layout). Only
# the link step differs between layouts; compiled packages come from the
# build cache.
build_arm() { # arm tree j seed
	local arm=$1 tree=$2 j=$3 seed=$4 pkg seen=" " ld=()
	[ "$seed" = 0 ] || ld=("-ldflags=-randlayout=$seed")
	mkdir -p "$out/bin/$arm/L$j"
	for pkg in "${pkgs[@]}"; do
		case $seen in *" $pkg "*) continue ;; esac
		seen="$seen$pkg "
		go -C "$tree" test -c ${ld[@]+"${ld[@]}"} -o "$out/bin/$arm/L$j/$(slug "$pkg").test" "$pkg" ||
			return 1
	done
}

seed_of() { # arm j -> the arm's seed for layout j (0 without randomization)
	if [ "$layouts" -eq 0 ]; then
		echo 0
	elif [ "$1" = base2 ]; then
		echo "${aa_seeds[$(($2 - 1))]}"
	else
		echo "${seeds[$(($2 - 1))]}"
	fi
}

tree_of() { # arm -> source tree
	case $1 in base | base2) echo "$base_tree" ;; head) echo "$head_tree" ;; esac
}

# build_layouts builds every layout of every arm for the current seeds.
build_layouts() {
	local arm j i n jobs=() names=() par t0
	t0=$(date +%s)
	rm -rf "${out:?}"/bin/base/L* "${out:?}"/bin/head/L* "${out:?}"/bin/base2/L* "${out:?}"/build-*.log
	# Layout 1 of base and head first, one at a time: on a cold cache it
	# compiles every package (the logs show progress), so the remaining
	# builds are links only.
	for arm in base head; do
		log "building $arm layout 1 of $nbin (seed $(seed_of $arm 1))"
		build_arm $arm "$(tree_of $arm)" 1 "$(seed_of $arm 1)" 2>&1 | tee "$out/build-$arm-L1.log" >&2 ||
			die "building the $arm test binaries failed (see build-$arm-L1.log)"
	done
	# The rest in parallel batches. The A/A' arm (-a) has its own layouts
	# only when layouts are randomized; otherwise it reuses the base binary.
	for ((j = 1; j <= nbin; j++)); do
		for arm in base head base2; do
			[ "$arm" != base2 ] || { [ $aa -eq 1 ] && [ "$layouts" -gt 0 ]; } || continue
			[ "$j" -gt 1 ] || [ "$arm" = base2 ] || continue
			jobs+=("$arm $j")
		done
	done
	par=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
	[ "$par" -ge 1 ] || par=1
	if [ ${#jobs[@]} -gt 0 ]; then
		log "linking ${#jobs[@]} more layout builds, $par at a time"
	fi
	for ((i = 0; i < ${#jobs[@]}; i += par)); do
		build_pids=() names=()
		for ((n = i; n < i + par && n < ${#jobs[@]}; n++)); do
			read -r arm j <<<"${jobs[$n]}"
			build_arm "$arm" "$(tree_of "$arm")" "$j" "$(seed_of "$arm" "$j")" >"$out/build-$arm-L$j.log" 2>&1 &
			build_pids+=($!) names+=("$arm-L$j")
		done
		for n in "${!build_pids[@]}"; do
			if ! wait "${build_pids[$n]}"; then
				cat "$out/build-${names[$n]}.log" >&2
				# die exits through cleanup, which stops the other jobs.
				die "building the ${names[$n]} test binaries failed"
			fi
		done
		build_pids=()
	done
	log "built the layouts in $(($(date +%s) - t0))s"
}
build_layouts

ir_note=""
if [ $ir -eq 1 ]; then
	if ! (cd "$head_tree" && go build -o "$out/bin/head/perfdriver" ./cmd/perfdriver) 2>"$out/perfdriver-head.log"; then
		ir=0 ir_note="cmd/perfdriver did not build in the head tree (see perfdriver-head.log)"
	elif ! (cd "$base_tree" && go build -o "$out/bin/base/perfdriver" ./cmd/perfdriver) 2>"$out/perfdriver-base.log"; then
		ir=0 ir_note="cmd/perfdriver did not build against the base revision (see perfdriver-base.log)"
	fi
fi

# --------------------------------------------------------------- pinning ---
pin=()
pin_desc="not pinned"
if [ "${PIN_CPU:-}" != none ] && command -v taskset >/dev/null 2>&1; then
	cpu=${PIN_CPU:-$(($(getconf _NPROCESSORS_ONLN) - 1))}
	pin=(taskset -c "$cpu")
	siblings=$(cat "/sys/devices/system/cpu/cpu$cpu/topology/thread_siblings_list" 2>/dev/null || echo "?")
	pin_desc="pinned to CPU $cpu (SMT siblings $siblings) with taskset"
fi

# --------------------------------------------- instruction counter ---
ir_backend=""
if [ $ir -eq 1 ]; then
	if command -v perf >/dev/null 2>&1 &&
		perf stat -x, -e instructions:u -- true 2>&1 | grep -Eq '^[0-9]+,'; then
		ir_backend=perf
	elif command -v valgrind >/dev/null 2>&1; then
		ir_backend=cachegrind
	elif [ "$(uname -s)" = Darwin ] && /usr/bin/time -l true 2>&1 | grep -q 'instructions retired'; then
		ir_backend=time
	else
		ir=0 ir_note="no instruction counter on this machine (perf stat lacks instructions:u, no valgrind)"
	fi
fi

# ----------------------------------------------------------- environment ---
{
	echo "date:        $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "base:        $base_sha"
	echo "head:        ${head_sha:-working tree of $(git -C "$root" rev-parse HEAD)}"
	echo "cpu model:   $(perf_cpu_model)"
	echo "go:          $(go version)"
	echo "kernel:      $(uname -srm)"
	if [ "$layouts" -gt 0 ]; then
		echo "layouts:     $layouts per arm, -ldflags=-randlayout seeds $((seed0 + 1))..$((seed0 + layouts)) (base, head), $((seed0 + layouts + 1))..$((seed0 + 2 * layouts)) (A/A')"
	else
		echo "layouts:     not randomized (-k 0)"
	fi
	echo "pinning:     $pin_desc"
	echo "gcoff env:   ${gcoff_env[*]}"
	echo "clocksource: $(cat /sys/devices/system/clocksource/clocksource0/current_clocksource 2>/dev/null || echo n/a)"
	echo "load:        $(uptime | sed 's/.*load average[s]*: //')"
	echo "instr count: ${ir_backend:-none}${ir_note:+ ($ir_note)}"
	if command -v perf >/dev/null 2>&1; then
		echo "perf probe:  $(perf stat -x, -e instructions:u -- true 2>&1 | head -n 3 | tr '\n' ' ' | cut -c 1-200)"
	else
		echo "perf probe:  perf not installed"
	fi
	if command -v lscpu >/dev/null 2>&1; then
		echo
		lscpu | grep -E '^(Model name|Architecture|CPU\(s\)|Thread\(s\) per core|Core\(s\) per socket|Socket\(s\)|L1d|L1i|L2|L3|Hypervisor vendor)'
	elif [ "$(uname -s)" = Darwin ]; then
		echo "cpu:         $(sysctl -n machdep.cpu.brand_string) ($(sysctl -n hw.ncpu) CPUs)"
	fi
} >"$out/env.txt"

# --------------------------------------------------------------- measure ---
run_line() { # arm config outfile bindir suite-line regex
	local arm=$1 config=$2 file=$3 bin=$4 i=$5 re=$6 tree pkg envs=()
	tree=$(tree_of "$arm")
	pkg=${pkgs[$i]}
	echo "suite-line: $i" >>"$file"
	if [ "$config" = gcoff ]; then envs=("${gcoff_env[@]}" GOMAXPROCS=1); else envs=(-u GOGC -u GOMEMLIMIT GOMAXPROCS=1); fi
	(cd "$tree/$pkg" && env ${envs[@]+"${envs[@]}"} ${pin[@]+"${pin[@]}"} "$bin/$(slug "$pkg").test" \
		-test.run '^$' -test.bench "$re" -test.benchmem -test.count 1 \
		-test.benchtime "$benchtime" -test.cpu 1) >"$out/run.log" 2>&1 ||
		{ cat "$out/run.log" >&2; die "$arm benchmark run failed: $pkg $re"; }
	grep -E '^(Benchmark|goos:|goarch:|pkg:|cpu:)' "$out/run.log" >>"$file" || true
}

run_arm() { # arm config outfile round
	local arm=$1 config=$2 file=$3 round=$4 bin i j seed
	j=$((round % nbin + 1))
	seed=$(seed_of "$arm" "$j")
	if [ "$arm" = base2 ] && [ "$layouts" -eq 0 ]; then
		bin=$out/bin/base/L1 # the identical-binary A/A control
	else
		bin=$out/bin/$arm/L$j
	fi
	# The gate groups samples by this benchfmt configuration line.
	[ "$seed" = 0 ] || echo "layout: $seed" >>"$file"
	for i in "${!pkgs[@]}"; do
		run_line "$arm" "$config" "$file" "$bin" "$i" "${regexes[$i]}"
	done
}

measure() { # config rounds arms...
	local config=$1 nr=$2 r arms order a
	shift 2
	arms=("$@")
	for a in "${arms[@]}"; do : >"$out/raw/$config-$a.txt"; done
	for ((r = 0; r < nr; r++)); do
		if [ ${#arms[@]} -eq 3 ]; then
			# All six orders of three arms, so each arm takes every position.
			case $((r % 6)) in
				0) order="0 1 2" ;; 1) order="1 2 0" ;; 2) order="2 0 1" ;;
				3) order="2 1 0" ;; 4) order="1 0 2" ;; 5) order="0 2 1" ;;
			esac
		elif [ ${#arms[@]} -eq 2 ]; then
			if [ $((r % 2)) -eq 0 ]; then order="0 1"; else order="1 0"; fi
		else
			order=0
		fi
		log "$config round $((r + 1))/$nr (layout $((r % nbin + 1)) of $nbin)"
		for a in $order; do run_arm "${arms[$a]}" "$config" "$out/raw/$config-${arms[$a]}.txt" "$r"; done
	done
}

primary_arms=(base head)
[ $aa -eq 1 ] && primary_arms+=(base2)

sec_rounds=$rounds
if [ "$layouts" -gt 0 ] && [ $gcsplit -eq 0 ]; then
	sec_rounds=$layouts
	[ "$sec_rounds" -le 10 ] || sec_rounds=10
fi

started=$(date +%s)
measure gcoff "$rounds" "${primary_arms[@]}"
[ $sec -eq 1 ] && measure gcon "$sec_rounds" base head

count_instructions() { # arm case n -> prints the count
	local arm=$1 c=$2 n=$3 tree log=$out/ir.log
	case $arm in base) tree=$base_tree ;; head) tree=$head_tree ;; esac
	# The environment is set outside the counter so that the counted
	# process is perfdriver itself, not env (valgrind does not follow exec).
	local envs=("${gcoff_env[@]}" GOMAXPROCS=1 GODEBUG=asyncpreemptoff=1)
	local drv=("$out/bin/$arm/perfdriver" -case "$c" -n "$n")
	case $ir_backend in
		perf)
			(cd "$tree" && env "${envs[@]}" perf stat -x, -e instructions:u -o "$log" -- "${drv[@]}") >/dev/null || return 1
			awk -F, '/instructions/ {print $1; exit}' "$log" ;;
		cachegrind)
			(cd "$tree" && env "${envs[@]}" valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null "${drv[@]}") >/dev/null 2>"$log" || return 1
			sed -n 's/.*I *refs: *\([0-9,]*\).*/\1/p' "$log" | tr -d , | head -n 1 ;;
		time)
			(cd "$tree" && env "${envs[@]}" /usr/bin/time -l "${drv[@]}") >/dev/null 2>"$log" || return 1
			awk '/instructions retired/ {print $1; exit}' "$log" ;;
	esac
}

# measure_ir writes raw/ir-{base,head}.txt; it returns 1 (with ir_note set)
# when a count fails, so the timing verdict is still produced.
measure_ir() {
	local samples cases c s arm n1 n2 i1 i2
	samples=${IR_SAMPLES:-5}
	cases=$(cd "$head_tree" && "$out/bin/head/perfdriver" -list)
	: >"$out/raw/ir-base.txt"
	: >"$out/raw/ir-head.txt"
	log "instructions/op via $ir_backend, $samples sample(s) per case"
	for c in $cases; do
		# Iteration counts: no counter is fully deterministic for Go (map
		# hash seeds change per process, so start-up and keyword lookups vary
		# a little) and interference only adds instructions, so every
		# backend takes several samples and the gate judges the minimum
		# count at each length (irEstimates in scripts/perf/gate). Five samples cost about a
		# minute more than three on the hosted runners (about 3.4e10 extra
		# instructions over both arms plus process start-ups), which the
		# -E 2100 extension deadline absorbs.
		# and runs enough operations to bury the start-up jitter. Cachegrind
		# is slow, so it runs fewer. Real-world operations parse up to 64
		# statements each.
		if [ $ir_backend = cachegrind ]; then
			case $c in rw/*) n1=10 n2=110 ;; *) n1=500 n2=5500 ;; esac
		else
			case $c in rw/*) n1=40 n2=440 ;; *) n1=2000 n2=22000 ;; esac
		fi
		for ((s = 0; s < samples; s++)); do
			for arm in base head; do
				if ! i1=$(count_instructions $arm "$c" $n1) || ! i2=$(count_instructions $arm "$c" $n2) ||
					[ -z "$i1" ] || [ -z "$i2" ]; then
					ir_note="$ir_backend gave no count for $arm $c (see ir.log in the artifact)"
					log "$ir_note"
					tail -n 20 "$out/ir.log" >&2 || true
					return 1
				fi
				if [ "$i2" -le "$i1" ]; then
					ir_note="$ir_backend counted fewer instructions for $n2 than for $n1 operations of $arm $c"
					log "$ir_note"
					return 1
				fi
				# The raw counts go with the derived sample: the gate takes the
				# minimum count of each length separately (a disturbed short
				# run lowers the derived sample, so its minimum is biased low).
				echo "BenchmarkPerfdriver/$c 1 $(((i2 - i1) / (n2 - n1))) instructions/op $n1 n1-ops $i1 n1-instructions $n2 n2-ops $i2 n2-instructions" >>"$out/raw/ir-$arm.txt"
			done
		done
	done
}

if [ $ir -eq 1 ] && ! measure_ir; then ir=0; fi

# ------------------------------------------------------------------ judge ---
benchstat_cmd() {
	if [ -n "${BENCHSTAT:-}" ]; then
		$BENCHSTAT "$@"
	elif command -v benchstat >/dev/null 2>&1; then
		benchstat "$@"
	else
		(cd "$root" && go run "golang.org/x/perf/cmd/benchstat@$BENCHSTAT_VERSION" "$@")
	fi
}

judge() { # extra gate flags...
	benchstat_cmd -alpha 0.01 -ignore layout,suite-line "base=$out/raw/gcoff-base.txt" "head=$out/raw/gcoff-head.txt" >"$out/benchstat.txt" 2>&1 ||
		log "benchstat failed; the report embeds its error output"
	local args=(-base "$out/raw/gcoff-base.txt" -head "$out/raw/gcoff-head.txt"
		-md "$out/report.md" -status "$out/status" -env "$out/env.txt" -benchstat "$out/benchstat.txt"
		-base-ref "$base_label" -head-ref "$head_label"
		-settings "$rounds interleaved rounds, $layout_desc, benchtime $benchtime, -cpu 1, GOMEMLIMIT $memlimit, $pin_desc.${ext_clause:+ $ext_clause}")
	args+=(-ext-max "$kmax" -ext-status "$ext_status")
	if [ -s "$out/raw/gcoff-base-ext.txt" ] && [ -s "$out/raw/gcoff-head-ext.txt" ]; then
		args+=(-base-ext "$out/raw/gcoff-base-ext.txt" -head-ext "$out/raw/gcoff-head-ext.txt")
	fi
	[ $aa -eq 1 ] && args+=(-aa "$out/raw/gcoff-base2.txt")
	[ $sec -eq 1 ] && args+=(-sec-base "$out/raw/gcon-base.txt" -sec-head "$out/raw/gcon-head.txt")
	if [ $ir -eq 1 ]; then
		args+=(-ir-base "$out/raw/ir-base.txt" -ir-head "$out/raw/ir-head.txt")
	elif [ -n "$ir_note" ]; then
		args+=(-ir-note "$ir_note")
	else
		args+=(-ir-note "not requested (-i)")
	fi
	[ $enforce -eq 1 ] && args+=(-enforce)
	[ $accepted -eq 1 ] && args+=(-accepted)
	[ -n "$title" ] && args+=(-report-only -title "$title")
	# The regressed list feeds the workflow's profile-on-failure step; a
	# gate from an older head tree has no -regressed flag.
	grep -q '"regressed"' "$gate_src/scripts/perf/gate/main.go" && args+=(-regressed "$out/regressed.tsv")
	(cd "$gate_src" && go run ./scripts/perf/gate "${args[@]}" "$@")
}

# Extension links finish in bounded batches before any measurements start.
build_ext() { # arm layout package...
	local arm=$1 j=$2 tree seed pkg
	shift 2
	tree=$(tree_of "$arm")
	seed=$(perf_ext_seed "$seed0" "$layouts" "$j")
	mkdir -p "$out/bin/$arm/L$j"
	for pkg in "$@"; do
		go -C "$tree" test -c "-ldflags=-randlayout=$seed" -o "$out/bin/$arm/L$j/$(slug "$pkg").test" "$pkg" || return 1
	done
}

extend() {
	local t0 deadline now j=$layouts stage maxr r0 end r J line arm order plan
	local par n i count need_more stop=0 jobs=() names=() batch_pkgs=() seen pkg
	t0=$(date +%s)
	deadline=$((t0 + budget))
	if [ "$ext_deadline" -gt 0 ] && [ $((ab_t0 + ext_deadline)) -lt "$deadline" ]; then
		deadline=$((ab_t0 + ext_deadline))
	fi
	ext_status=done ext_j=$layouts
	: >"$out/raw/gcoff-base-ext.txt"
	: >"$out/raw/gcoff-head-ext.txt"
	par=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
	[ "$par" -ge 1 ] || par=1
	for ((stage = 1; stage <= 3; stage++)); do
		# Planning is part of the extension budget too.
		if [ "$(date +%s)" -ge "$deadline" ]; then ext_status=budget; break; fi
		plan=$out/plan-$stage.tsv
		judge ${final_flags[@]+"${final_flags[@]}"} -plan "$plan" || die "extension planning failed"
		maxr=$(perf_plan_max "$plan")
		[ "$maxr" -gt 0 ] || break
		count=$(awk -F '\t' '$1 == "need" { n++ } END { print n+0 }' "$plan")
		log "extension stage $stage: $count benchmarks need up to $maxr more layouts"
		ext_stages=$stage
		for ((r0 = 0; r0 < maxr; r0 += 8)); do
			if [ "$(date +%s)" -ge "$deadline" ]; then ext_status=budget; stop=1; break; fi
			end=$((r0 + 8)); [ "$end" -le "$maxr" ] || end=$maxr
			jobs=() ext_dirs=()
			for ((r = r0; r < end; r++)); do
				J=$((j + 1 + r))
				for arm in base head; do
					jobs+=("$arm $J $r")
					ext_dirs+=("$out/bin/$arm/L$J")
				 done
			done
			for ((i = 0; i < ${#jobs[@]}; i += par)); do
				build_pids=() names=()
				for ((n = i; n < i + par && n < ${#jobs[@]}; n++)); do
					read -r arm J r <<<"${jobs[$n]}"
					batch_pkgs=() seen=" "
					while IFS= read -r line; do
						pkg=${pkgs[$line]}
						case $seen in *" $pkg "*) continue ;; esac
						seen="$seen$pkg "
						batch_pkgs+=("$pkg")
					 done < <(perf_plan_lines "$plan" "$r")
					build_ext "$arm" "$J" ${batch_pkgs[@]+"${batch_pkgs[@]}"} >"$out/build-ext-$arm-L$J.log" 2>&1 &
					build_pids+=($!) names+=("ext-$arm-L$J")
				 done
				for n in "${!build_pids[@]}"; do
					if ! wait "${build_pids[$n]}"; then
						cat "$out/build-${names[$n]}.log" >&2
						die "building the ${names[$n]} test binaries failed"
					fi
				 done
				build_pids=()
			done
			for ((r = r0; r < end; r++)); do
				if [ "$(date +%s)" -ge "$deadline" ]; then ext_status=budget; stop=1; break; fi
				J=$((j + 1 + r))
				if [ $((J % 2)) -eq 0 ]; then order="base head"; else order="head base"; fi
				for arm in $order; do
					echo "layout: $(perf_ext_seed "$seed0" "$layouts" "$J")" >>"$out/raw/gcoff-$arm-ext.txt"
					while IFS= read -r line; do
						awk -F '\t' -v line="$line" -v r="$r" '$1 == "need" && $2 == line && $3 > r { print "adaptive-planned: " $7 }' "$plan" >>"$out/raw/gcoff-$arm-ext.txt"
						run_line "$arm" gcoff "$out/raw/gcoff-$arm-ext.txt" "$out/bin/$arm/L$J" "$line" "$(perf_plan_regex "$plan" "$line" "$r")"
					 done < <(perf_plan_lines "$plan" "$r")
				 done
				ext_j=$J
			done
			for pkg in ${ext_dirs[@]+"${ext_dirs[@]}"}; do rm -rf "${pkg:?}"; done
			ext_dirs=()
			[ "$stop" -eq 0 ] || break
		done
		[ "$stop" -eq 0 ] || break
		j=$((j + maxr))
	done
	if [ "$ext_status" = done ] && [ "$stage" -gt 3 ]; then
		judge ${final_flags[@]+"${final_flags[@]}"} -plan "$out/plan-final.tsv" || die "extension final planning failed"
		need_more=$(perf_plan_max "$out/plan-final.tsv")
		[ "$need_more" -eq 0 ] || ext_status=stages
	fi
	ext_seconds=$(($(date +%s) - t0))
	ext_count=$(awk '/^adaptive-planned: / { sub(/^adaptive-planned: /, ""); names[$0]=1 } END { for (name in names) n++; print n+0 }' "$out/raw/gcoff-base-ext.txt")
	ext_warmups=$(awk '/^adaptive-planned: / { sub(/^adaptive-planned: /, ""); planned[$0]=1 } /^Benchmark/ { name=$1; sub(/-[0-9]+$/, "", name); names[name]=1 } END { for (name in names) if (!(name in planned)) n++; print n+0 }' "$out/raw/gcoff-base-ext.txt")
	ext_k=$(awk -v k="$layouts" '/^layout:/ { seed=$2 } /^Benchmark/ { name=$1; sub(/-[0-9]+$/, "", name); if (!seen[name,seed]++) n[name]++ } END { for (name in n) if (n[name]>max) max=n[name]; print k+max }' "$out/raw/gcoff-base-ext.txt")
	{
		echo "extension:   $ext_stages stage(s), layouts $((layouts + 1))..$ext_j, seeds $(perf_ext_seed "$seed0" "$layouts" "$((layouts + 1))")..$(perf_ext_seed "$seed0" "$layouts" "$ext_j"), ${ext_seconds}s, $ext_status"
	} >>"$out/env.txt"
	log "extension done in ${ext_seconds}s ($ext_status)"
}

# The gate tool comes from the head tree; an older head (bench:ab of an
# arbitrary revision pair) may not have it, so fall back to this checkout's.
gate_src=$head_tree
[ -d "$gate_src/scripts/perf/gate" ] || gate_src=$root

ext_clause="adaptive layouts: off (budget ${budget}s, cap $kmax)."
if [ "$budget" -gt 0 ] && [ "$layouts" -gt 0 ]; then
	ext_clause="adaptive layouts: budget ${budget}s, cap $kmax; awaiting the stage-1 verdict."
fi
gate_rc=0
judge || gate_rc=$?
log "gate exited $gate_rc"
if [ $gate_rc -le 1 ] && [ $gate -eq 1 ] && [ "$(cat "$out/status")" = noisy ]; then
	mkdir -p "$out/raw/attempt1"
	mv "$out"/raw/gcoff-*.txt "$out/raw/attempt1/"
	[ "$gcsplit" -eq 1 ] && cp "$out"/raw/gcon-*.txt "$out/raw/attempt1/"
	cp "$out/report.md" "$out/status" "$out/benchstat.txt" "$out/raw/attempt1/"
	if [ "$layouts" -gt 0 ]; then
		# Measuring the same binaries again would repeat whatever made the
		# A/A' noisy if it was the layouts. Link every arm afresh with the
		# next block of seeds (links only, compiles are cached), so the
		# re-measurement is an independent draw of layouts.
		set_seeds $((seed0 + 2 * layouts))
		log "A/A' control noisy; re-linking with fresh layouts ($layout_desc) and measuring the primary metric once more"
		echo "retry:       $layout_desc" >>"$out/env.txt"
		build_layouts
	else
		log "A/A control noisy; measuring the primary metric once more"
	fi
	measure gcoff "$rounds" "${primary_arms[@]}"
	# Keep the GC split's default-GC arms on the same layouts as the GC-off
	# arms it is subtracted from.
	[ "$gcsplit" -eq 1 ] && measure gcon "$sec_rounds" base head
	gate_rc=0
	final_flags=(-final)
	judge ${final_flags[@]+"${final_flags[@]}"} || gate_rc=$?
	log "gate exited $gate_rc"
fi
if [ "$gate_rc" -le 1 ] && [ "$budget" -gt 0 ] && [ "$layouts" -gt 0 ]; then
	case $(cat "$out/status") in
		pass | regression) extend ;;
		noisy | inconclusive) ext_status=skipped ;;
	esac
fi
if [ "$ext_status" != off ]; then
	if [ "$ext_status" = skipped ]; then
		ext_clause="adaptive layouts: skipped (timings not judged; budget ${budget}s, cap $kmax)."
		echo "extension:   skipped (timings not judged; budget ${budget}s, cap $kmax)" >>"$out/env.txt"
	else
		ext_clause="adaptive layouts: budget ${budget}s, cap $kmax; $ext_count planned benchmarks extended to up to $ext_k layouts, $ext_warmups line warm-ups, in $ext_stages stage(s), ${ext_seconds}s, $ext_status."
	fi
	gate_rc=0
	judge ${final_flags[@]+"${final_flags[@]}"} || gate_rc=$?
else
	echo "extension:   off (budget ${budget}s, cap $kmax)" >>"$out/env.txt"
fi
if [ "${gcsplit:-0}" -eq 1 ] && [ -f "$out/report.md" ]; then
	{
		echo
		echo "### GC split: default GC vs GC off (GOMEMLIMIT $memlimit)"
		echo
		echo "Medians over $sec_rounds rounds per arm, ns/op, -cpu 1. GC ns/op is the net difference between the default-GC and GC-off medians (it also absorbs any difference in page reuse and fresh-page cost between the two modes, so read it as a net figure, not pure collector time): growth there without growth in GC-off time points at heap kept live across GC cycles (for example tables built at package init), not at slower code."
		echo
		perf_gc_split_table "$out/raw/gcon-base.txt" "$out/raw/gcon-head.txt" "$out/raw/gcoff-base.txt" "$out/raw/gcoff-head.txt"
	} >>"$out/report.md"
fi
log "measured in $(($(date +%s) - started))s; verdict $(cat "$out/status" 2>/dev/null || echo unknown)"
[ -f "$out/report.md" ] && cat "$out/report.md"
case $gate_rc in 0 | 1) exit $gate_rc ;; *) die "gate failed (exit $gate_rc)" ;; esac
