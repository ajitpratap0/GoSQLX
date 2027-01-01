#!/usr/bin/env bash
# validate.sh — Run gosqlx validate on discovered SQL files.
# Inputs (env): INPUT_CONFIG, INPUT_DIALECT, INPUT_STRICT, INPUT_SHOW_STATS,
#               INPUT_FAIL_ON_ERROR, INPUT_TIMEOUT
# Outputs: validated-files, invalid-files, validation-time (GITHUB_OUTPUT)
set -euo pipefail
umask 077

TIMEOUT="${INPUT_TIMEOUT:-600}"

# Cross-platform millisecond timestamp (macOS date lacks %3N)
millis() {
  python3 -c 'import time; print(int(time.time()*1000))'
}

# Cross-platform timeout (macOS lacks timeout, use gtimeout or perl fallback)
run_with_timeout() {
  local secs="$1"
  shift
  if command -v timeout &>/dev/null; then
    timeout "$secs" "$@"
  elif command -v gtimeout &>/dev/null; then
    gtimeout "$secs" "$@"
  else
    # Fallback: run without timeout
    "$@"
  fi
}

# annotation_path escapes a path for the file= property of a workflow command,
# the way @actions/core does, so an annotation lands on the real file and a
# file name cannot end the property or start another command.
annotation_path() {
  local p="${1#./}"
  p="${p//\%/%25}"
  p="${p//$'\r'/%0D}"
  p="${p//$'\n'/%0A}"
  p="${p//:/%3A}"
  p="${p//,/%2C}"
  printf '%s' "$p"
}

# Build validation command
CMD=("$HOME/go/bin/gosqlx" validate)

if [ -n "${INPUT_CONFIG:-}" ] && [ -f "$INPUT_CONFIG" ]; then
  echo "Using config file: $INPUT_CONFIG"
  export GOSQLX_CONFIG="$INPUT_CONFIG"
elif [ -n "${INPUT_CONFIG:-}" ]; then
  echo "::warning::Config file not found: $INPUT_CONFIG"
fi

DIALECT="${INPUT_DIALECT:-}"
if [ -n "$DIALECT" ]; then
  if [[ "$DIALECT" =~ ^(generic|postgresql|mysql|mariadb|sqlserver|oracle|sqlite|snowflake|bigquery|redshift|clickhouse|duckdb)$ ]]; then
    CMD+=(--dialect "$DIALECT")
  else
    echo "::warning::Invalid dialect '$DIALECT', skipping dialect flag"
  fi
fi

if [ "${INPUT_STRICT:-false}" = "true" ]; then
  CMD+=(--strict)
fi

if [ "${INPUT_SHOW_STATS:-false}" = "true" ]; then
  CMD+=(--stats)
fi

CMD+=(--verbose)

START_TIME=$(millis)
VALIDATED=0
INVALID=0
RESULTS_FILE="$RUNNER_TEMP/gosqlx-validation-files.bin"
: > "$RESULTS_FILE"

while IFS= read -r file; do
  SAFE_FILE=$(annotation_path "$file")
  echo "Validating: $file"

  ERROR=""
  if run_with_timeout "$TIMEOUT" "${CMD[@]}" -- "$file" 2>&1; then
    echo "✓ Valid: $file"
    VALIDATED=$((VALIDATED + 1))
  else
    EXIT=$?
    if [ "$EXIT" -eq 124 ]; then
      ERROR="Validation timed out after ${TIMEOUT}s"
      echo "::error file=$SAFE_FILE::Validation timed out after ${TIMEOUT}s"
    else
      ERROR="SQL validation failed"
      echo "::error file=$SAFE_FILE::SQL validation failed"
    fi
    echo "✗ Invalid: $file"
    INVALID=$((INVALID + 1))
  fi

  # Persist only status and filename. Raw CLI errors can include SQL text.
  printf '%s\0%s\0' "$file" "$ERROR" >> "$RESULTS_FILE"
done < "$RUNNER_TEMP/gosqlx-files.txt"

END_TIME=$(millis)
DURATION=$((END_TIME - START_TIME))

echo "::notice::Validation complete: $VALIDATED valid, $INVALID invalid files (${DURATION}ms)"

echo "validated-files=$VALIDATED" >> "$GITHUB_OUTPUT"
echo "invalid-files=$INVALID" >> "$GITHUB_OUTPUT"
echo "validation-time=$DURATION" >> "$GITHUB_OUTPUT"

# Job summary
{
  echo "## SQL Validation Results"
  echo ""
  echo "| Metric | Value |"
  echo "|--------|-------|"
  echo "| Files Validated | $VALIDATED |"
  echo "| Validation Errors | $INVALID |"
  echo "| Duration | ${DURATION}ms |"
  echo "| Throughput | $(awk "BEGIN {printf \"%.2f\", $VALIDATED * 1000 / ($DURATION + 1)}") files/sec |"
} >> "$GITHUB_STEP_SUMMARY"

if [ "$INVALID" -gt 0 ] && [ "${INPUT_FAIL_ON_ERROR:-true}" = "true" ]; then
  echo "::error::Validation failed with $INVALID invalid file(s)"
  exit 1
fi
