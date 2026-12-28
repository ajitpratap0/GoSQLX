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


def valid_change(change, revision, base, head, overlap=None):
    """Mirror Query.inspect's state precedence. Only the CLI compares bindings."""
    if revision not in ("old", "new", "both"):
        return False
    if head == "broken" and (base == "ok" or revision == "new"):
        return change == "new_break"
    if overlap == "broken" and (base == "ok" or head == "ok"):
        return change == "overlap_break"
    if "incomplete" in (base, head, overlap):
        return change == "incomplete"
    if head == "broken":
        return change == "pre_existing"
    if base == "broken":
        return change == ("requires_schema" if revision == "new" else "resolved")
    return change in ("unchanged", "changed_binding", "changed_column")


def reject_constant(_):
    # Python accepts NaN and +/-Infinity by default, even in unused fields.
    raise ValueError("invalid JSON number")


def summarize(report, overlap, gate):
    queries = report["queries"]
    if type(report["version"]) is not int or report["version"] != 1:
        raise ValueError
    if not isinstance(queries, list) or not queries:
        raise ValueError
    breaks = incomplete_versions = 0
    broken = incomplete = changed = 0
    snapshots = ("base", "overlap", "head") if overlap else ("base", "head")
    for query in queries:
        if ("overlap" in query) != overlap:
            raise ValueError
        states = {name: query[name]["state"] for name in snapshots}
        if any(state not in ("ok", "broken", "incomplete") for state in states.values()):
            raise ValueError
        change = query["change"]
        if not valid_change(change, query["revision"], **states):
            raise ValueError
        breaks += change in ("new_break", "overlap_break")
        changed += change in ("changed_binding", "changed_column")
        # Compare counts versions, while the summary counts individual checks.
        incomplete_versions += "incomplete" in states.values()
        broken += sum(state == "broken" for state in states.values())
        incomplete += sum(state == "incomplete" for state in states.values())

    for key, expected in (("breaks", breaks), ("incomplete", incomplete_versions)):
        if type(report[key]) is not int or report[key] != expected:
            raise ValueError

    # Only numeric fields reach Markdown. Keep SQL, file names and errors local.
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write(
            "### GoSQLX rollout review\n\n"
            "| Query versions | New or overlap breaks | Broken checks | Incomplete checks | Binding or column changes |\n"
            "| ---: | ---: | ---: | ---: | ---: |\n"
            f"| {len(queries)} | {breaks} | {broken} | {incomplete} | {changed} |\n"
        )
    if gate == "strict":
        return int(any(query["change"] != "unchanged" for query in queries))
    return int(gate == "breaks" and breaks > 0)


def supported_dialect(binary, dialect, directory, child_env):
    """Use the trusted CLI's registry, including its '# alias pg = postgresql' lines."""
    result = subprocess.run(
        [str(binary), "validate", "--list-dialects"], cwd=directory, env=child_env,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        check=True, text=True,
    )
    for line in result.stdout.splitlines():
        if line.startswith("# alias "):
            line = line.removeprefix("# alias ").partition(" = ")[0]
        if dialect and dialect == line:
            return True
    return False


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
    dialect = env.get("REVIEW_DIALECT", "postgresql").strip().lower()
    args.extend(["--dialect=" + dialect, "--", workspace_path(root, env["REVIEW_OLD"])])

    # A private runner directory prevents config discovery in the checkout.
    # Pass no workflow credentials or command files to the subprocess.
    directory = Path(tempfile.mkdtemp(prefix="gosqlx-review-", dir=temp))
    published = False
    try:
        child_env = {"HOME": str(directory), "PATH": os.defpath}
        if not supported_dialect(binary, dialect, directory, child_env):
            print("Invalid review dialect. See gosqlx validate --list-dialects.", file=sys.stderr)
            return 2
        report = directory / "report.json"
        with report.open("xb") as output:
            subprocess.run(
                args, cwd=directory, env=child_env, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.DEVNULL, check=True,
            )
        with report.open("rb") as source:
            data = json.load(source, parse_constant=reject_constant)
            status = summarize(data, bool(env.get("REVIEW_OVERLAP_SCHEMA")), gate)
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"report={report}\n")
        published = True
        return status
    finally:
        if not published:
            shutil.rmtree(directory)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError:
        print("GoSQLX rollout failed. Check CLI compatibility and inputs locally.", file=sys.stderr)
        sys.exit(2)
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        print("Invalid review inputs, runner environment, or GoSQLX v1 report.", file=sys.stderr)
        sys.exit(2)
