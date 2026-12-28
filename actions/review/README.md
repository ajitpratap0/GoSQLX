# GoSQLX rollout review

Use a Linux runner with Bash, Python 3.9+ at `/usr/bin/python3` and a trusted
`gosqlx` on PATH outside the checkout. The CLI must support `review rollout -f json`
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
`default-schema`, `workload` and `dialect` (default `postgresql`). Use plain
CREATE TABLE snapshots and avoid symlinks. The action parses SQL offline and
does not install software, upload results, or require a token.

| Gate | When findings fail the step |
| --- | --- |
| `advisory` (default) | Never |
| `breaks` | The report counts one or more new or overlap breaks |
| `strict` | Any broken or incomplete check across any supplied snapshot, or a changed binding or column |

Invalid inputs, CLI failures and inconsistent reports fail every mode. The
action checks change labels against snapshot states and reconciles both
report totals before publishing. The summary counts individual incomplete
checks, while JSON counts each affected query version once. The full report
can contain sensitive identifiers.
Use `steps.rollout.outputs.report` in a later step of the same job to read its
path under the runner's temporary directory. No report is uploaded automatically.

Run `bash actions/review/smoke.sh` for an offline check with a stub CLI.
