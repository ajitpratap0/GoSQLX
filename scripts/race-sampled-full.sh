#!/usr/bin/env bash
# Run, without -race, every package whose race-detector runs sample or skip
# work, so CI still checks all of it.
#
# Under -race (task test:race, the CI race shards, the Windows and macOS Test jobs)
# corpus correctness sweeps check a strided subset of their inputs
# (internal/racedetect), and timing-ratio scaling checks
# (scaletest.AssertLinearGrowth) and script integration tests are skipped, to
# stay inside the 120s per-package limit. This list is the single source for
# the Tests and Release workflows; internal/racedetect's
# TestRaceReducedPackagesRunWithoutRaceInCI keeps it complete and checks that
# both workflows run this script.
#
# TestPerformanceRegression compares absolute ns/op with baselines, which only
# holds on an idle runner, so it is skipped here: the Performance Regression
# job runs it alone.
#
# Usage: scripts/race-sampled-full.sh [extra go test flags]
set -euo pipefail

packages=(
	./cmd/gosqlx/cmd
	./internal/scaletest
	./pkg/advisor
	./pkg/formatter
	./pkg/gosqlx
	./pkg/linter
	./pkg/linter/rules/performance
	./pkg/sql/parser
	./pkg/sql/security
	./pkg/sql/tokenizer
	./pkg/transpiler
	./scripts/perf/gate
)

go test -count=1 -timeout 20m -skip '^TestPerformanceRegression$' "$@" "${packages[@]}"
