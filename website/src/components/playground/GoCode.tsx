'use client';
import { memo, useRef, useState, type CSSProperties } from "react";
import Link from "next/link";
import { highlightGoLine } from "@/lib/go-highlight";
import { useScrollSteps } from "@/components/ui/useScrollSteps";
import CopyAction from "./CopyAction";
import { dialectLabel } from "./dialects";
import { goSnippet, TASKS } from "./goSnippet";

const INSTALL = "go get github.com/ajitpratap0/GoSQLX";

/** The Go program that gives the answers on this page, ready to run. The page scroll goes through its tasks. */
export const GoCode = memo(function GoCode({ sql, dialect, target, old }: { sql: string; dialect: string; target: string; old: boolean }) {
  const [at, setAt] = useState(0);
  const [switched, setSwitched] = useState(false);
  const track = useRef<HTMLElement>(null);
  const held = useRef<HTMLDivElement>(null);
  const go = useScrollSteps(track, held, {
    count: TASKS.length,
    onStep: (i) => {
      setAt(i);
      setSwitched(true);
    },
  });
  const task = TASKS[at].id;
  const code = goSnippet(task, sql, dialect, target);
  return (
    <section ref={track} aria-label="Do this in Go" className="scroll-track pg-go" style={{ "--count": TASKS.length } as CSSProperties}>
      <div ref={held} className="scroll-pin grid gap-x-12 gap-y-3 lg:grid-cols-[18rem_minmax(0,1fr)]">
        <div>
          <h2 className="text-lg text-fg">Do this in Go</h2>
          <p className="mt-1 text-sm text-fg-muted">{old ? "From the last valid query." : "Your query is already in the program."}</p>
        </div>
        <div data-pin-from className="min-w-0">
          <fieldset className="min-w-0">
            <legend className="sr-only">What the program does</legend>
            <div className="relative grid grid-cols-5 rounded-lg border border-border">
              <span aria-hidden="true" className="marker inset-y-0 rounded-lg bg-fg/[0.09]" />
              {TASKS.map((t, i) => (
                <label key={t.id} className="relative flex min-h-9 cursor-pointer items-center justify-center rounded-lg text-sm text-fg-muted transition-colors hover:text-fg has-checked:text-fg has-focus-visible:outline-2 has-focus-visible:outline-accent pointer-coarse:min-h-11">
                  <input
                    type="radio"
                    name="go-task"
                    checked={i === at}
                    onChange={() => {
                      go(i);
                    }}
                    className="sr-only"
                  />
                  {t.label}
                </label>
              ))}
            </div>
          </fieldset>
          <div className="mt-1 flex min-h-11 items-center justify-between gap-2">
            <p className="text-xs text-fg-muted">
              {task === "convert" ? `From ${dialectLabel(dialect)} to ${dialectLabel(target)}, the dialect that is open above.` : `Reads the query as ${dialect === "generic" ? "generic SQL" : dialectLabel(dialect)}.`}
            </p>
            <CopyAction text={() => code} label="Copy the Go program" />
          </div>
          <pre tabIndex={0} aria-label="Go program" className="pg-program overscroll-x-contain rounded-lg bg-code-bg font-mono text-xs leading-5">
            <div key={task} className={switched ? "swap-in" : undefined}>
              <code className="block w-max min-w-full p-4" style={{ "--step": at } as CSSProperties}>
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
            </div>
          </pre>
          <div className="mt-1 flex flex-wrap items-center gap-x-2 text-sm">
            <code className="min-w-0 break-all font-mono text-xs text-fg-muted">{INSTALL}</code>
            <CopyAction text={() => INSTALL} label="Copy the install command" />
            <Link href="/docs/getting-started/" className="link-arrow inline-flex min-h-11 items-center text-accent hover:underline sm:ml-auto">
              Getting started
            </Link>
          </div>
        </div>
      </div>
    </section>
  );
});
