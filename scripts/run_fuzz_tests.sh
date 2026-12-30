#!/bin/bash
# Script to run all fuzz tests for GoSQLX
# Usage: ./scripts/run_fuzz_tests.sh [duration]
# Example: ./scripts/run_fuzz_tests.sh 30s

set -e

DURATION=${1:-30s}
echo "Running fuzz tests with duration: $DURATION"

# go test exits 0 when -fuzz matches nothing, so check that the target exists.
run_fuzz() {
    local target=$1 pkg=$2 listed
    listed=$(go test -list "^${target}\$" "$pkg")
    if ! grep -qx "$target" <<<"$listed"; then
        echo "Error: fuzz target $target not found in $pkg" >&2
        return 1
    fi
    go test -fuzz="^${target}\$" -fuzztime="$DURATION" -run=^Fuzz "$pkg"
}

echo ""
echo "=== Running Tokenizer Fuzz Tests ==="
echo ""

echo "1. FuzzTokenizer (main tokenizer fuzzing)..."
run_fuzz FuzzTokenizer ./pkg/sql/tokenizer/

echo ""
echo "2. FuzzTokenizerUTF8Boundary..."
run_fuzz FuzzTokenizerUTF8Boundary ./pkg/sql/tokenizer/

echo ""
echo "=== Running Parser Fuzz Tests ==="
echo ""

echo "1. FuzzParse (main parser fuzzing)..."
run_fuzz FuzzParse ./pkg/sql/parser/

echo ""
echo "2. Recursion depth limits (regular tests; there is no fuzz target for these)..."
go test -count=1 -run=^TestRecursionDepthLimit ./pkg/sql/parser/

echo ""
echo "=== Fuzz Testing Complete ==="
echo ""
echo "Summary:"
echo "- All fuzz tests passed"
echo "- No crashes or panics detected"
echo "- Corpus saved to testdata/fuzz/ directories"
echo ""
echo "To view corpus:"
echo "  ls -R pkg/sql/tokenizer/testdata/fuzz/"
echo "  ls -R pkg/sql/parser/testdata/fuzz/"
