'use client';
import { memo, useState, type CSSProperties } from "react";
import Link from "next/link";
import { highlightGoLine } from "@/lib/go-highlight";
import CopyAction from "./CopyAction";
import { dialectLabel } from "./dialects";
import { goSnippet, TASKS, type Task } from "./goSnippet";
import { Panel } from "./ResultParts";

const INSTALL = "go get github.com/ajitpratap0/GoSQLX";

/** The Go program that gives the answers on this page, ready to run. */
export const GoCode = memo(function GoCode({ sql, dialect, target, old }: { sql: string; dialect: string; target: string; old: boolean }) {
  const [task, setTask] = useState<Task>("parse");
  const code = goSnippet(task, sql, dialect, target);
  const at = TASKS.findIndex((t) => t.id === task);
  return (
    <Panel title="Do this in Go" old={old} actions={<CopyAction text={() => code} label="Copy the Go program" />}>
      <fieldset className="reveal min-w-0">
        <legend className="sr-only">What the program does</legend>
        <div className="relative grid grid-cols-5 rounded-lg border border-border" style={{ "--count": TASKS.length, "--at": at } as CSSProperties}>
          <span aria-hidden="true" className="marker marker-glide inset-y-0 rounded-lg bg-fg/[0.09]" />
          {TASKS.map((t) => (
            <label key={t.id} className="relative flex min-h-9 cursor-pointer items-center justify-center rounded-lg text-sm text-fg-muted transition-colors hover:text-fg has-checked:text-fg has-focus-visible:outline-2 has-focus-visible:outline-accent pointer-coarse:min-h-11">
              <input
                type="radio"
                name="go-task"
                checked={t.id === task}
                onChange={() => {
                  setTask(t.id);
                }}
                className="sr-only"
              />
              {t.label}
            </label>
          ))}
        </div>
      </fieldset>
      <p className="reveal mt-2 text-xs text-fg-muted">
        {task === "convert" ? `From ${dialectLabel(dialect)} to ${dialectLabel(target)}, the dialect that is open above.` : `Reads the query as ${dialect === "generic" ? "generic SQL" : dialectLabel(dialect)}.`}
      </p>
      <div className="reveal mt-2 min-w-0">
      <pre key={task} tabIndex={0} aria-label="Go program" className="swap-in overflow-auto sm:max-h-[23rem] overscroll-x-contain rounded-lg bg-code-bg p-4 font-mono text-xs leading-5">
        <code>
          {code.split("\n").map((line, i) => (
            <span key={i} className="block min-h-5">
              {highlightGoLine(line).map((s, j) => (
                <span key={j} className={s.cls}>
                  {s.text}
                </span>
              ))}
            </span>
          ))}
        </code>
      </pre>
      </div>
      <div className="reveal mt-2 flex flex-wrap items-center gap-x-2 text-sm">
        <code className="min-w-0 break-all font-mono text-xs text-fg-muted">{INSTALL}</code>
        <CopyAction text={() => INSTALL} label="Copy the install command" />
        <Link href="/docs/getting-started/" className="link-arrow inline-flex min-h-11 items-center text-accent hover:underline sm:ml-auto">
          Getting started
        </Link>
      </div>

    </Panel>
  );
});
