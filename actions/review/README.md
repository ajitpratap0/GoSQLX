# GoSQLX rollout review

**Linux runners only.** Use `runs-on: ubuntu-latest` or a self-hosted Linux
runner with Bash and Python 3.9+ at `/usr/bin/python3`. Both `RUNNER_TEMP` and
the trusted `gosqlx` executable on `PATH` must be outside the checkout.
The CLI must support `validate --list-dialects`, `review rollout -f json`
and report version 1. Pin the action and CLI to matching, reviewed revisions.
Do not load the action or build the binary from an untrusted change.

After checkout, add this step with your pinned action revision and workspace-relative paths.

```yaml
- name: Review schema compatibility
  id: rollout
  uses: ajitpratap0/GoSQLX/actions/review@<reviewed-commit-sha>
  with:
    base-schema: db/current.sql
    head-schema: db/proposed.sql
    old: queries/
    gate: advisory
```

Supply `new` to check another file or directory alongside `old`. Omit it
to assess a schema-only change. Optional inputs include `overlap-schema`,
`default-schema`, `workload` and `dialect` (default `postgresql`). The action
accepts names and aliases from `gosqlx validate --list-dialects`. Use plain
CREATE TABLE snapshots and avoid symlinks. The action parses SQL offline and
does not install software, upload results, or require a token.

| Gate | When findings fail the step |
| --- | --- |
| `advisory` (default) | Never |
| `breaks` | The report counts one or more new or overlap breaks |
| `strict` | Any query version whose change is not `unchanged` |

Strict mode fails on `changed_binding` or `changed_column` even if every
snapshot check passes and the change is intentional and compatible.
It also fails on pre-existing or resolved breaks and incomplete checks.
Choose `breaks` to block only new or overlap breaks.

Invalid inputs, CLI failures and inconsistent reports fail every mode. The
action checks change labels against snapshot states and reconciles both
report totals before publishing. The summary counts individual incomplete
checks, while JSON counts each affected query version once.

## Report cleanup

The action writes the full JSON report under `RUNNER_TEMP`. It can contain
sensitive identifiers. Failed runs discard unpublished reports. The job
summary shows only counts. Keep the report out of logs, caches and
artifacts unless you intend to share it.

Read `steps.rollout.outputs.report` only in trusted steps in the same job.
Delete the file immediately after the last consumer, even if the gate fails.
If you only need the summary, put this step directly after the review.

```yaml
- name: Delete the local rollout report
  if: ${{ always() && steps.rollout.outputs.report != '' }}
  shell: bash
  env:
    REPORT: ${{ steps.rollout.outputs.report }}
  run: rm -f -- "$REPORT"
```

On self-hosted runners, use an ephemeral runner or configure a runner cleanup
hook to remove this job's `gosqlx-review-*` directories under `RUNNER_TEMP`
before reuse. An interrupted job can leave files behind without publishing
a report path or running the cleanup step.

## Test the Action

Run `bash actions/review/smoke.sh` for offline fixtures with a stub CLI.
In a trusted checkout, run `task build:cli` and then
`bash actions/review/smoke.sh --real` to check the installed dialect list,
alias resolution and a strict rollout against the built executable.
