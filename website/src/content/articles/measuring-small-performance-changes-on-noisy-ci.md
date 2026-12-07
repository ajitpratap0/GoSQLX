---
title: "Measuring small performance changes on noisy CI"
description: "How GoSQLX looks for a 3% slowdown on shared GitHub runners: interleaved A/B rounds, randomized code layouts, an A/A' control and adaptive extra layouts."
date: 2026-12-06
tags: [go, performance, benchmarks, ci]
---

A parser that runs a simple query in a few hundred nanoseconds can lose 3% to an innocent-looking change, and nobody will notice in review. Catching that on a pull request is hard for a mundane reason: GitHub-hosted runners are shared virtual machines. The CPU model changes from job to job, neighbours come and go, and a single 100ms benchmark run can land tens of percent away from its siblings.

GoSQLX has a performance gate for this, described in [docs/PERFORMANCE_METHODOLOGY.md](https://github.com/ajitpratap0/GoSQLX/blob/main/docs/PERFORMANCE_METHODOLOGY.md) and implemented in `scripts/perf/ab.sh`, `scripts/perf/gate/` and `.github/workflows/perf-gate.yml`. This post explains how it works and why. For the cross-parser comparison, see [Parsing SQL in Go: benchmark methodology and results](/blog/parsing-sql-in-go-benchmarks/).

## Ratios inside one job, never absolute numbers

The first rule is that a result only means something as a ratio between two builds measured in the same job. The workflow header says it directly: hosted runners come with different CPU models (the comment lists EPYC 7763, 9V74, 9V45 and a Xeon 8573C), so every report names the CPU and compares base and head of the same job only.

This is also why the checked-in `performance_baselines.json` is not the gate. Its own `purpose` field says it is a smoke test: loose ns/op ceilings with 60-65% tolerances that catch order-of-magnitude breakage, "not a performance gate". Its notes record CI runners measuring roughly 1.5-3.2x slower than the Apple M4 the numbers came from, so a fixed ceiling cannot see a 3% change.

## Interleaving base and head

`ab.sh` builds test binaries for the base revision (the PR's merge base) and the head with the same toolchain, then runs them alternately. In the measurement loop, with two arms, even rounds run base then head and odd rounds run head then base; with three arms (when the A/A' control is present) it rotates through all six orders so each arm takes every position. Slow drift in machine load therefore lands on both arms about equally.

The primary metric runs with `GOGC=off`, `GOMAXPROCS=1`, and, where `taskset` exists, pinned to one CPU. Removing garbage collection leaves mutator time, which has lower variance. With `GOGC=off` and no limit the heap only grows and every new byte pays a first-touch page fault, so `lib.sh` also sets `GOMEMLIMIT` (default `64MiB`, override with `PERF_GOMEMLIMIT`). The trade-off: timings include a small GC share, and each collection drains the `sync.Pool`s, so `allocs/op` is exact for the gated suite but not for large-input benchmarks.

## Code layout is a hidden variable

Interleaving removes drift but not a second source of error: where the linker puts each function. Alignment, branch-predictor aliasing and cache aliasing shift timing by a few percent, so a change that adds no work but moves code by a few bytes can look like a regression. The methodology document says that with one binary per arm such a change could look 3-10% slower or faster, citing PR #931 and its control runs.

The Go linker has a flag for this, `-randlayout=<seed>`, which shuffles the order of functions. `ab.sh` builds each arm as K binaries, one per seed. This is the function that does it:

```bash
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
```

Only the link step differs; compiled packages come from the build cache. Base and head use the same K seeds (default 20), and round `r` runs layout `r mod K`. The workflow seeds from the run id and attempt, so every run and re-run gets fresh layouts, and the report records the seeds for `ab.sh -S`. Linking a trivial program with seeds 1 and 2 produces binaries with different hashes, so the flag does change the output.

## The layout is the unit of comparison

Once each arm spans K layouts, the statistics have to respect that. All samples from one binary share its layout offset, so pooling them treats one draw of the offset as many independent draws. `compareLayouts` in `scripts/perf/gate/gate.go` instead summarises each layout by the median of its samples and compares the K per-layout values of each arm with an exact Mann-Whitney U test (`mannWhitney` in `stats.go`).

The reported effect is the Hodges-Lehmann ratio, the median of head/base over all pairs of layouts. One run disturbed by another tenant can be tens of percent off; ranks and a median of pairwise ratios ignore that where a mean would not. The test is unpaired because equal seeds do not give corresponding layouts once the symbol lists differ. The gate also controls false discoveries across the suite with a Benjamini-Hochberg step (`benjaminiHochberg` in `stats.go`), because with 30-odd benchmarks each tested at 0.01, luck alone would flag one too often; this step holds the chance of any false time regression on a no-op change to 1%.

The thresholds are the defaults in `DefaultConfig`:

```go
// excerpt of DefaultConfig() in scripts/perf/gate/gate.go
Alpha:            0.01,
TimePct:          3,
GeomeanPct:       1.5,
BytesPct:         2,
IrPct:            1.5,
AADeltaPct:       3,
AANoisyFraction:  10,
```

A benchmark fails on time when it is 3% or more slower and significant; the suite geomean has its own 1.5% limit. `allocs/op` has no percentage: a significant increase in any gated benchmark fails, and `B/op` fails above 2%.

## An A/A' arm to measure the floor

The gate also measures noise directly. With `-a` (implied by `-G`), `ab.sh` runs the base revision a second time under a disjoint set of seeds, interleaved with the real arms. Running the identical binary twice could not see layout variance; this arm is exposed to the same spread as the A/B comparison.

If more than 10% of benchmarks move by more than 3% between base and this A/A' arm, the run is noisy and the timings are not judged. The job then re-links every arm with a fresh block of seeds (links only; compiles are cached) and measures once more. A second noisy result is `inconclusive`, which the gate treats as neutral, not a failure. The verdict set in `gate.go` is `pass`, `regression`, `noisy` and `inconclusive`. The report also counts benchmarks the time rule would have flagged inside the A/A' comparison; that should almost always be zero.

## Counting instructions instead of time

Time on a shared runner is the weakest signal, so the gate backs it with a counter that does not depend on load. `cmd/perfdriver` runs a fixed parse workload (one case per invocation) a fixed number of times. `ab.sh` runs it at two iteration counts under `perf stat -e instructions:u`, and divides the difference in instructions by the difference in iterations, which cancels start-up and corpus loading. Benchmarks run for a fixed time, so their operation counts vary and cannot serve.

The backend is probed at run time: `perf stat` if it works (the workflow notes counters only where the PMU allows), otherwise `valgrind --tool=cachegrind`, otherwise macOS `/usr/bin/time -l`. If none exists, the report says so. Instruction growth above 1.5% fails the gate. Because `GOMEMLIMIT` applies here too, the count carries a small GC share proportional to `B/op`.

## A power budget for quiet benchmarks

Twenty layouts is enough for some benchmarks and not for others. A benchmark with a wide layout spread may be unable to show a 5% slowdown at the significance level the suite-wide correction requires. The gate estimates the power of the U test from within-arm dispersion (never from the head-base difference) and lists benchmarks below 80% in a "Low power" section.

With `-G`, the default `-B 600` gives a 600-second budget to fix that by adding base and head layouts in batches of at most eight, up to three stages, capped by `-K` (default 200). The workflow sets `-E 2100` as a deadline for starting extension work, which keeps the job inside its 40-minute step and 45-minute job limit. If the cap or the time runs out, the report names the benchmark still underpowered and why; instruction counts, `allocs/op` and the suite geomean keep guarding it meanwhile.

## Why it is still in shadow mode

The workflow header and the job name ("A/B perf gate (shadow)") are explicit: the gate reports on pull requests and never fails them. `PERF_GATE_ENFORCE` is `'false'`, and only when it is `'true'` does the workflow pass `-e` to `ab.sh`. Enforcement is meant to come only after that shadow period; the workflow header says to flip `PERF_GATE_ENFORCE` then. Once it is on, a maintainer can accept a known regression with the `perf-regression-accepted` label plus a written justification in the PR body.

The cost is about 13.5 minutes of measurement plus up to 10 for extension, and a statistics program with its own tests (`scripts/perf/gate/*_test.go`). The benefit is a verdict that stays meaningful on hardware nobody controls and says "I cannot tell" when it cannot. Gated benchmarks are listed in `scripts/perf/gate-suite.txt`; run the same machinery locally with `task bench:ab` or `task bench:gate`.
