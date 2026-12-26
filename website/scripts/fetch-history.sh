#!/usr/bin/env bash
# Completes a shallow clone, so that src/lib/docs.ts can read the date each docs
# page last changed from git history. Runs as part of `npm run build` (prebuild).
#
# Vercel clones only the latest commits and leaves no usable remote, so the
# history is fetched from the public repository. Only commits and trees are
# needed (--filter=blob:none). The build must not fail over a date: when the
# fetch fails, pages with an unknown date show none.
set -uo pipefail

REPO_URL="https://github.com/ajitpratap0/GoSQLX.git"

[[ "$(git rev-parse --is-shallow-repository 2>/dev/null)" == "true" ]] || exit 0

head="$(git rev-parse HEAD)"
if git fetch --quiet --no-tags --unshallow --filter=blob:none "$REPO_URL" "$head" ||
  git fetch --quiet --no-tags --unshallow "$REPO_URL" "$head"; then
  echo "fetch-history: fetched the full git history"
else
  echo "fetch-history: could not fetch the git history; pages with an unknown date will show none" >&2
fi
exit 0
