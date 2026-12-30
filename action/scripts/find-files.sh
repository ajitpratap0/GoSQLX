#!/usr/bin/env bash
# find-files.sh — Locate SQL files matching the given glob pattern.
# Inputs (env): INPUT_FILES: patterns or paths separated by spaces or newlines,
#               relative to the current (working) directory
# Outputs: file-count (GITHUB_OUTPUT), file list (RUNNER_TEMP/gosqlx-files.txt)
set -euo pipefail

# The step already runs in the working-directory input (a missing directory
# fails there), so check the current directory rather than resolving the input
# a second time.
REPO_ROOT=$(git rev-parse --show-toplevel 2>/dev/null || echo "$GITHUB_WORKSPACE")
WORKDIR_ABS=$(pwd -P)
if [[ "$WORKDIR_ABS" != "$REPO_ROOT"* ]]; then
  echo "::error::Working directory must be within repository: $WORKDIR_ABS"
  exit 1
fi

# Sanitize file pattern to prevent command injection
PATTERN="${INPUT_FILES:-**/*.sql}"
if echo "$PATTERN" | grep -qE '[;&|`$()]'; then
  echo "::error::File pattern contains invalid characters: $PATTERN"
  exit 1
fi

echo "Finding SQL files matching pattern: $PATTERN"

# Patterns are never passed to eval or left to the shell to glob: braces are
# expanded here and matching is done by find.

# Print one pattern per {a,b} alternative.
expand_braces() {
  local re='^(.*)\{([^{}]*,[^{}]*)\}(.*)$' head tail alt alts
  if [[ "$1" =~ $re ]]; then
    head="${BASH_REMATCH[1]}"
    alts="${BASH_REMATCH[2]},"
    tail="${BASH_REMATCH[3]}"
    while [ -n "$alts" ]; do
      alt="${alts%%,*}"
      alts="${alts#*,}"
      expand_braces "$head$alt$tail"
    done
  else
    printf '%s\n' "$1"
  fi
}

# Print the find -path patterns for $2 (after the finished prefix $1), in which
# each /**/ stands for no directory or for any number of them.
expand_globstar() {
  if [[ "$2" == *'/**/'* ]]; then
    local head="${2%%'/**/'*}" tail="${2#*'/**/'}"
    expand_globstar "$1$head/" "$tail"
    expand_globstar "$1$head/*/" "$tail"
  else
    printf '%s\n' "$1$2"
  fi
}

# Succeed if $1 names a regular file below the working directory, reached
# without "..", or symlinks. Such a name is a file, even with [ ] in it.
is_listed_file() {
  local dir expected="$WORKDIR_ABS"
  [[ "$1" != /* ]] && [ -f "$1" ] && [ ! -L "$1" ] || return 1
  dir=$(dirname -- "$1")
  if [ "$dir" != "." ]; then
    expected="$expected/$dir"
  fi
  [ "$(cd -- "$dir" && pwd -P)" = "$expected" ]
}

# Print the files matched by one pattern without braces. As in find -path,
# * also matches /.
find_matches() {
  local pattern="$1" variant
  while [[ "$pattern" == ./* ]]; do pattern="${pattern#./}"; done
  if is_listed_file "$pattern"; then
    printf '%s\n' "./$pattern"
  elif [[ "$pattern" == "**/*.sql" ]]; then
    find . -type f -name "*.sql" 2>/dev/null || true
  elif [[ "$pattern" == "*.sql" ]]; then
    find . -maxdepth 1 -type f -name "*.sql" 2>/dev/null || true
  elif [[ "$pattern" =~ ^([^][*?]+)/\*\*/([^/]+)$ ]]; then
    find "./${BASH_REMATCH[1]}" -type f -name "${BASH_REMATCH[2]}" 2>/dev/null || true
  else
    local paths=()
    while IFS= read -r variant; do
      if [ ${#paths[@]} -gt 0 ]; then paths+=(-o); fi
      paths+=(-path "$variant")
    done < <(expand_globstar "" "./$pattern")
    find . -type f \( "${paths[@]}" \) 2>/dev/null || true
  fi
}

# Print the files matched by one list entry.
match_entry() {
  local pattern
  while IFS= read -r pattern; do
    find_matches "$pattern"
  done < <(expand_braces "$1")
}

warn_no_match() {
  local entry="${1//%/%25}"
  echo "::warning::No SQL files matched pattern: $entry"
}

# Entries are separated by newlines or spaces. A line that matches as a whole
# is one entry, so that paths containing spaces keep working.
MATCHES=""
while IFS= read -r line; do
  line="${line#"${line%%[![:space:]]*}"}"
  line="${line%"${line##*[![:space:]]}"}"
  [ -n "$line" ] || continue

  found=$(match_entry "$line")
  if [ -n "$found" ]; then
    MATCHES+="$found"$'\n'
    continue
  fi

  read -r -a words <<< "$line"
  for word in "${words[@]}"; do
    found=$(match_entry "$word")
    if [ -n "$found" ]; then
      MATCHES+="$found"$'\n'
    else
      warn_no_match "$word"
    fi
  done
done <<< "$PATTERN"

FILES=$(printf '%s' "$MATCHES" | sort -u)

if [ -z "$FILES" ]; then
  echo "No SQL files found matching pattern: $PATTERN"
  echo "file-count=0" >> "$GITHUB_OUTPUT"
  exit 0
fi

FILE_COUNT=$(echo "$FILES" | wc -l | tr -d ' ')
echo "Found $FILE_COUNT SQL file(s)"
sed -n '1,10p' <<< "$FILES"
if [ "$FILE_COUNT" -gt 10 ]; then
  echo "... and $((FILE_COUNT - 10)) more files"
fi

echo "$FILES" > "$RUNNER_TEMP/gosqlx-files.txt"
echo "file-count=$FILE_COUNT" >> "$GITHUB_OUTPUT"
