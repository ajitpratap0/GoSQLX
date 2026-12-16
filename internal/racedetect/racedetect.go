// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// Package racedetect reports whether the race detector instruments the
// binary, so corpus correctness sweeps can check a deterministic subset of
// their inputs under -race.
//
// The race-enabled runs (task test:race, task check, the CI race shards and
// the CI Test job) have a 120s per-package limit on 4-vCPU runners, which a
// full corpus x dialect sweep under race instrumentation exceeds. The race
// detector looks for data races, which a sample of the inputs exercises as
// well as all of them; the correctness of every input is checked by the full
// sweeps, which run without -race in `task test` and in the CI Test
// (ubuntu-latest) job's "Race-sampled tests (full, no race)" step (also run
// by the Release workflow). A package that samples or skips work under -race
// must be listed in scripts/race-sampled-full.sh, which that step runs.
package racedetect

// Keep reports whether input i of a corpus sweep is checked: every input
// without the race detector, every stride-th one (i % stride == 0) with it.
// Striding an input list ordered by file keeps every file represented when
// the stride is below its statement count, and a sweep keeps its "no input
// checked" guard because input 0 is always kept.
func Keep(i, stride int) bool {
	return !Enabled || stride <= 1 || i%stride == 0
}
