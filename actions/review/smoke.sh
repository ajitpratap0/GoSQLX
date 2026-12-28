#!/bin/bash
# Offline tests. Pass --real to check the locally built CLI instead of the stub.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
tmp=$(cd "$tmp" && pwd -P)
export RUNNER_TEMP="$tmp/temp" GITHUB_WORKSPACE="$tmp/checkout"
export GITHUB_OUTPUT="$tmp/output" GITHUB_STEP_SUMMARY="$tmp/summary"
mkdir -p "$RUNNER_TEMP" "$GITHUB_WORKSPACE" "$tmp/bin"
if [[ ${1:-} == --real ]]; then
  build=$(cd "$here/../../build" && pwd -P)
  [[ -x "$build/gosqlx" ]] || { echo "Run task build:cli first" >&2; exit 1; }
  export PATH="$build:$PATH"
  export REVIEW_BASE_SCHEMA=schema.sql REVIEW_HEAD_SCHEMA=schema.sql REVIEW_OLD=read.sql
  export REVIEW_GATE=strict REVIEW_NEW='' REVIEW_OVERLAP_SCHEMA='' REVIEW_DEFAULT_SCHEMA='' REVIEW_WORKLOAD=''
  echo 'CREATE TABLE orders(id INT);' >"$GITHUB_WORKSPACE/schema.sql"
  echo 'SELECT id FROM orders;' >"$GITHUB_WORKSPACE/read.sql"
  for dialect in postgresql pg; do
    : >"$GITHUB_OUTPUT"
    : >"$GITHUB_STEP_SUMMARY"
    REVIEW_DIALECT="$dialect" /usr/bin/python3 -I "$here/review.py"
    grep -Fxq '| 1 | 0 | 0 | 0 | 0 |' "$GITHUB_STEP_SUMMARY"
    report=$(sed -n 's/^report=//p' "$GITHUB_OUTPUT")
    [[ "$report" == "$RUNNER_TEMP/"* && -s "$report" ]]
    grep -Eq '"dialect":[[:space:]]*"postgresql"' "$report"
  done
  echo 'review action with built CLI passed'
  exit 0
fi
export PATH="$tmp/bin:$PATH"
cat >"$tmp/bin/gosqlx" <<'SH'
#!/bin/bash
set -eu
dir=$(dirname "$0")
if [[ "$1 $2" == "validate --list-dialects" ]]; then
  printf '%s\n' postgresql sqlite '# alias pg = postgresql'
  exit 0
fi
[[ "$1 $2 $3 $4" == "review rollout -f json" ]]
[[ ! -e "$dir/fail" ]] || exit 3
printf '%s\n' "$@" >"$dir/args"
echo '::warning::untrusted' >&2
cat "$dir/response"
SH
chmod +x "$tmp/bin/gosqlx"
cd "$GITHUB_WORKSPACE"
export REVIEW_BASE_SCHEMA=base.sql REVIEW_HEAD_SCHEMA=head.sql REVIEW_OLD='-old $(false).sql'
export REVIEW_NEW='' REVIEW_OVERLAP_SCHEMA='' REVIEW_DEFAULT_SCHEMA='' REVIEW_WORKLOAD=''
export REVIEW_DIALECT=postgresql
touch base.sql head.sql "./$REVIEW_OLD" new.sql counts.json overlap.sql

fixture() {
  printf '{"version":1,"breaks":%s,"incomplete":%s,"queries":[{"file":"::warning::untrusted","change":"%s","base":{"state":"%s"},"head":{"state":"%s"}%s,"revision":"%s"}]}\n' \
    "$1" "$2" "$3" "$4" "$5" "${6:-}" "${7:-both}" >"$tmp/bin/response"
}

check() {
  local gate=$1 want=$2 rc=0 report
  : >"$GITHUB_OUTPUT"
  : >"$GITHUB_STEP_SUMMARY"
  REVIEW_GATE="$gate" /usr/bin/python3 -I "$here/review.py" >"$tmp/log" 2>&1 || rc=$?
  if [[ "$rc" != "$want" ]]; then
    cat "$tmp/log" >&2
    echo "gate $gate expected $want, got $rc" >&2
    exit 1
  fi
  if grep -q 'untrusted' "$tmp/log" "$GITHUB_STEP_SUMMARY" "$GITHUB_OUTPUT"; then exit 1; fi
  if [[ "$want" == 2 ]]; then
    [[ ! -s "$GITHUB_OUTPUT" && ! -s "$GITHUB_STEP_SUMMARY" ]]
    return
  fi
  report=$(sed -n 's/^report=//p' "$GITHUB_OUTPUT")
  [[ "$report" == "$RUNNER_TEMP/"* && -s "$GITHUB_STEP_SUMMARY" ]]
  [[ $(grep -c '^### GoSQLX' "$GITHUB_STEP_SUMMARY") == 1 ]]
  cmp "$report" "$tmp/bin/response"
}

fixture 1 0 new_break ok broken
check advisory 0
grep -Fxq '| 1 | 1 | 1 | 0 | 0 |' "$GITHUB_STEP_SUMMARY"
check breaks 1
check strict 1
fixture 0 0 requires_schema broken ok '' new
check breaks 0
check strict 1
fixture 0 0 resolved broken ok
check strict 1
fixture 0 0 pre_existing broken broken
check strict 1
fixture 0 1 incomplete ok incomplete
check strict 1
check breaks 0
fixture 0 0 changed_binding ok ok
check strict 1
fixture 0 0 changed_column ok ok
check breaks 0
check strict 1
grep -Fxq '| 1 | 0 | 0 | 0 | 1 |' "$GITHUB_STEP_SUMMARY"
fixture 0 0 unchanged ok ok
check strict 0

# Malformed reports are errors even in advisory mode. No report or summary
# should be published when a gate cannot trust its inputs.
fixture 0 1 unchanged ok ok
mkdir "$tmp/invalid"
RUNNER_TEMP="$tmp/invalid" check advisory 2
rmdir "$tmp/invalid" # Never retain an invalid report.
fixture 0 0 incomplete incomplete ok
check strict 2
fixture 0 0 new_break ok broken
check breaks 2
fixture 1 0 unchanged ok ok
check advisory 2
fixture 0 0 unexpected ok ok
check strict 2
fixture 0 0 unchanged ok broken
check advisory 2
fixture 0 0 pre_existing broken broken '' new
check advisory 2
fixture 0 0 unchanged ok ok '' unknown
check advisory 2
fixture 0 0 unchanged ok unknown
check advisory 2
fixture 1 0 new_break broken broken '' new
check breaks 1

export REVIEW_NEW=new.sql REVIEW_OVERLAP_SCHEMA=overlap.sql REVIEW_DEFAULT_SCHEMA='--help' REVIEW_WORKLOAD=counts.json
fixture 0 1 incomplete ok ok ',"overlap":{"state":"incomplete"}'
check strict 1
for arg in "--new=$PWD/new.sql" "--overlap-schema=$PWD/overlap.sql" '--default-schema=--help' \
    "--workload=$PWD/counts.json" "$PWD/$REVIEW_OLD" "--base-schema=$PWD/base.sql" "--head-schema=$PWD/head.sql" '--dialect=postgresql'; do
  grep -Fxq -- "$arg" "$tmp/bin/args"
done
fixture 1 0 overlap_break ok ok ',"overlap":{"state":"broken"}'
check breaks 1
check strict 1
fixture 0 0 overlap_break ok ok ',"overlap":{"state":"broken"}'
check advisory 2
# A break can take precedence over incompleteness on another snapshot.
# Count each affected version once, even when several checks are incomplete.
cat >"$tmp/bin/response" <<'JSON'
{"version":1,"breaks":2,"incomplete":3,"queries":[
  {"revision":"old","change":"new_break","base":{"state":"ok"},"head":{"state":"broken"},"overlap":{"state":"incomplete"}},
  {"revision":"both","change":"overlap_break","base":{"state":"incomplete"},"head":{"state":"ok"},"overlap":{"state":"broken"}},
  {"revision":"new","change":"incomplete","base":{"state":"incomplete"},"head":{"state":"incomplete"},"overlap":{"state":"incomplete"}}
]}
JSON
check advisory 0
grep -Fxq '| 3 | 2 | 2 | 5 | 0 |' "$GITHUB_STEP_SUMMARY"
check breaks 1
check strict 1
printf 'bad json' >"$tmp/bin/response"
check advisory 2
for number in NaN Infinity -Infinity; do
  fixture 0 0 unchanged ok ok ',"overlap":{"state":"ok"}'
  sed "s/\"::warning::untrusted\"/$number/" "$tmp/bin/response" >"$tmp/invalid.json"
  mv "$tmp/invalid.json" "$tmp/bin/response"
  check advisory 2
  check strict 2
done
fixture 0 0 unchanged ok ok
check advisory 2 # missing requested overlap
unset REVIEW_OVERLAP_SCHEMA
check typo 2
REVIEW_DIALECT=' PG ' check advisory 0
grep -Fxq -- '--dialect=pg' "$tmp/bin/args"
REVIEW_DIALECT=sqlite check advisory 0
grep -Fxq -- '--dialect=sqlite' "$tmp/bin/args"
(unset REVIEW_DIALECT; check advisory 0)
grep -Fxq -- '--dialect=postgresql' "$tmp/bin/args"
rm -f "$tmp/bin/args"
REVIEW_DIALECT='::warning::untrusted' check advisory 2
grep -Fq 'gosqlx validate --list-dialects' "$tmp/log"
[[ ! -e "$tmp/bin/args" ]]
touch "$tmp/bin/fail"
check advisory 2
rm -f "$tmp/bin/args"
rm -f "$tmp/bin/fail"
touch "$tmp/outside.sql"
ln -s "$tmp" escape
REVIEW_NEW=escape/outside.sql check advisory 2
REVIEW_BASE_SCHEMA=../outside.sql check advisory 2
REVIEW_OLD="$tmp/outside.sql" check advisory 2
REVIEW_HEAD_SCHEMA='' check advisory 2
cp "$tmp/bin/gosqlx" ./gosqlx
PATH="$PWD:$PATH" check advisory 2
RUNNER_TEMP="$PWD" check advisory 2
[[ ! -e "$tmp/bin/args" ]]
echo 'review action smoke tests passed'
