# Copyright 2026 GoSQLX Authors
# SPDX-License-Identifier: Apache-2.0
"""Run the trusted CLI without loading repository config or printing input data."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def workspace_path(root, value):
    path = Path(value)
    if not value or path.is_absolute() or ".." in path.parts:
        raise ValueError
    current = root
    for part in path.parts:
        current /= part
        if current.is_symlink():
            raise ValueError
    current = current.resolve(strict=True)
    current.relative_to(root)
    # The CLI's file walker rejects any nested symlink in a query directory.
    return str(current)


def summarize(report, overlap, gate):
    queries = report["queries"]
    if type(report["version"]) is not int or report["version"] != 1:
        raise ValueError
    if not isinstance(queries, list) or not queries:
        raise ValueError
    breaks = report["breaks"]
    for count in (breaks, report["incomplete"]):
        if type(count) is not int or not 0 <= count <= len(queries):
            raise ValueError
    broken = incomplete = changed = 0
    snapshots = ("base", "overlap", "head") if overlap else ("base", "head")
    for query in queries:
        if ("overlap" in query) != overlap:
            raise ValueError
        changed += query["change"] in ("changed_binding", "changed_column")
        for name in snapshots:
            state = query[name]["state"]
            if state not in ("ok", "broken", "incomplete"):
                raise ValueError
            broken += state == "broken"
            incomplete += state == "incomplete"

    # Only numeric fields reach Markdown. Keep SQL, file names and errors local.
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write(
            "### GoSQLX rollout review\n\n"
            "| Query versions | New or overlap breaks | Broken checks | Incomplete checks | Binding or column changes |\n"
            "| ---: | ---: | ---: | ---: | ---: |\n"
            f"| {len(queries)} | {breaks} | {broken} | {incomplete} | {changed} |\n"
        )
    if gate == "strict":
        return int(bool(broken or incomplete or changed or breaks))
    return int(gate == "breaks" and breaks > 0)


def main():
    env = os.environ
    gate = env.get("REVIEW_GATE", "advisory")
    if gate not in ("advisory", "breaks", "strict"):
        raise ValueError
    root = Path(env["GITHUB_WORKSPACE"]).resolve(strict=True)
    temp = Path(env["RUNNER_TEMP"]).resolve(strict=True)
    binary = Path(shutil.which("gosqlx") or "").resolve(strict=True)
    if not binary.is_file() or any(p == root or root in p.parents for p in (temp, binary)):
        raise ValueError
    args = [str(binary), "review", "rollout", "-f", "json"]
    for name in ("base-schema", "head-schema", "overlap-schema", "new", "workload"):
        value = env.get("REVIEW_" + name.replace("-", "_").upper(), "")
        if value or name in ("base-schema", "head-schema"):
            args.append(f"--{name}={workspace_path(root, value)}")
    if env.get("REVIEW_DEFAULT_SCHEMA"):
        args.append("--default-schema=" + env["REVIEW_DEFAULT_SCHEMA"])
    args.extend(["--dialect=" + env["REVIEW_DIALECT"], "--", workspace_path(root, env["REVIEW_OLD"])])

    # A private runner directory prevents config discovery in the checkout.
    # Pass no workflow credentials or command files to the subprocess.
    directory = Path(tempfile.mkdtemp(prefix="gosqlx-review-", dir=temp))
    report = directory / "report.json"
    with report.open("xb") as output:
        subprocess.run(
            args, cwd=directory, env={"HOME": str(directory), "PATH": os.defpath},
            stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL, check=True,
        )
    with report.open("rb") as source:
        status = summarize(json.load(source), bool(env.get("REVIEW_OVERLAP_SCHEMA")), gate)
    with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"report={report}\n")
    return status


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError:
        print("GoSQLX rollout failed. Check CLI compatibility and inputs locally.", file=sys.stderr)
        sys.exit(2)
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        print("Invalid review inputs, runner environment, or GoSQLX v1 report.", file=sys.stderr)
        sys.exit(2)
