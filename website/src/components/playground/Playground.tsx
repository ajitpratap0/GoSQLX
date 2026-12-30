'use client';
import "./playground.css";
import { lazy, Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore, type CSSProperties } from "react";
import { highlightSql } from "@/lib/sql-highlight";
import { BOARD, type BoardDialect } from "./answers";
import type { SqlRange } from "./astLink";
import CopyAction, { PANE_ACTION } from "./CopyAction";
import { DialectBoard } from "./DialectBoard";
import { DIALECTS, DIALECT_NAMES, dialectLabel } from "./dialects";
import type { EditorErrorMarker } from "./editorDiagnostics";
import type { HighlightSource } from "./editorHighlight";
import { ExampleChips } from "./ExampleChips";
import { EXAMPLES, type Example } from "./examples";
import { Findings, SyntaxError } from "./Findings";
import { findingsOf, notesOf } from "./findingList";
import { GoCode } from "./GoCode";
import { Headline } from "./Headline";
import { countBoard, headline, problemHeadline } from "./answerText";
import { boardRows } from "./boardRows";
import { MOVE, reducedMotion } from "@/lib/motion";
import { useScrollSteps } from "@/components/ui/useScrollSteps";
import { hasComments } from "./sqlChanges";
import { Outline } from "./Outline";
import { factsOf, outline } from "./treeRows";
import { Panel } from "./ResultParts";
import SaveGif from "./SaveGif";
import { dropDraft, fromFragment, hasQuery, keepDraft, keptDraft, MAX_LINK, toFragment, type Draft } from "./share";
import { SAMPLE, useAnswers } from "./useAnswers";
import { useWasm } from "./WasmLoader";

const formatDuration = (us: number) => (us < 1000 ? `${Math.max(1, Math.round(us / 10) * 10)} µs` : `${(us / 1000).toFixed(1)} ms`);

/** Loaded after the first paint; until then the same SQL is shown as text. */
const Editor = lazy(() => import("./SqlEditor"));

function StaticEditor({ sql }: { sql: string }) {
  const ref = useRef<HTMLPreElement>(null);
  // The editor needs a frame to wrap its lines; hold this height until it has.
  useLayoutEffect(() => {
    const pane = ref.current?.parentElement;
    return () => {
      if (!pane) return;
      pane.style.minHeight = `${pane.offsetHeight}px`;
      setTimeout(() => {
        pane.style.minHeight = "";
      }, 600);
    };
  }, []);
  return (
    <pre ref={ref} className="pg-editor-static">
      {sql.split("\n").map((line, n) => (
        <span key={n} className="block">
          {highlightSql(line).map((s, i) => (
            <span key={i} className={s.cls}>{s.text}</span>
          ))}
          {"\n"}
        </span>
      ))}
    </pre>
  );
}

const noSubscription = () => () => undefined;

/** Speaks the answer once typing has paused, instead of after every key. */
function Announcer({ text }: { text: string }) {
  const [said, setSaid] = useState("");
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    const timer = setTimeout(() => {
      setSaid(text);
    }, 1200);
    return () => {
      clearTimeout(timer);
    };
  }, [text]);
  return <p className="sr-only" role="status">{said}</p>;
}

const MAX_FACTS = 24;

function FactRow({ label, values }: { label: string; values: string[] }) {
  if (values.length === 0) return null;
  return (
    <div className="grid grid-cols-[5.5rem_minmax(0,1fr)] gap-2">
      <dt className="text-fg-muted">{label}</dt>
      <dd className="break-words font-mono text-xs leading-5 text-fg">
        {values.slice(0, MAX_FACTS).join(", ")}
        {values.length > MAX_FACTS && ` and ${values.length - MAX_FACTS} more`}
      </dd>
    </div>
  );
}

export default function Playground() {
  /** The first answers came with the page, so the parser's 4 MB wait until the visitor does something. */
  const [wanted, setWanted] = useState(false);
  useEffect(() => {
    const signs = ["pointermove", "pointerdown", "touchstart", "keydown", "scroll"];
    const want = () => {
      setWanted(true);
    };
    for (const sign of signs) window.addEventListener(sign, want, { once: true, passive: true });
    return () => {
      for (const sign of signs) window.removeEventListener(sign, want);
    };
  }, []);
  const { ready, error: loadError, api, progress } = useWasm(wanted);
  const inBrowser = useSyncExternalStore(noSubscription, () => true, () => false);
  const [sql, setSql] = useState(EXAMPLES[0].sql);
  const [dialect, setDialect] = useState(EXAMPLES[0].dialect);
  /** Whether the SQL was last replaced by a rewritten form of itself. */
  const [glide, setGlide] = useState(false);
  const [damaged, setDamaged] = useState(false);
  const { current, valid } = useAnswers(api, sql, dialect);
  const [open, setOpen] = useState<BoardDialect | null>("sqlserver");
  const [caret, setCaret] = useState<{ text: () => string; offset: number } | null>(null);
  const [link, setLink] = useState<SqlRange | null>(null);
  const [reveal, setReveal] = useState<{ line: number; column: number } | null>(null);
  /** Whether the visitor has started to use the tool. From then on the page scroll leaves the query alone. */
  const [own, setOwn] = useState(false);
  const takeOver = useCallback(() => {
    setOwn(true);
  }, []);
  /** What an example or a conversion replaced, for Undo. */
  const [replaced, setReplaced] = useState<Draft | null>(null);

  // A shared link wins over this tab's own draft. The query leaves the address
  // bar at once, so it is not part of what error reports or statistics record.
  /** Whether the visitor has changed anything; until then the example says nothing about the kept draft. */
  const touched = useRef(false);
  useEffect(() => {
    const load = (kept: Draft | null) => {
      if (!kept) return;
      setWanted(true);
      setOwn(true);
      setGlide(false);
      setSql(kept.sql);
      setDialect(kept.dialect);
      setReplaced(null);
    };
    const takeLink = () => {
      if (!hasQuery(location.hash)) return false;
      const shared = fromFragment(location.hash, DIALECT_NAMES);
      history.replaceState(history.state, "", location.pathname + location.search);
      setDamaged(shared === null);
      load(shared);
      return shared !== null;
    };
    if (!takeLink()) load(keptDraft(DIALECT_NAMES));
    window.addEventListener("hashchange", takeLink);
    return () => {
      window.removeEventListener("hashchange", takeLink);
    };
  }, []);
  useEffect(() => {
    // An example that only came by with the scroll is not a draft.
    if (!own) return;
    if (sql !== EXAMPLES[0].sql || dialect !== EXAMPLES[0].dialect) keepDraft({ sql, dialect });
    else if (touched.current) dropDraft();
  }, [own, sql, dialect]);

  const answers = current ?? SAMPLE;
  const shown = valid ?? SAMPLE;
  const empty = !sql.trim();
  const problem = empty ? null : answers.problem;
  const old = problem !== null || empty;

  const facts = useMemo(() => (shown.ast ? factsOf(shown.ast) : null), [shown.ast]);
  const rows = useMemo(() => (shown.ast ? outline(shown.ast, shown.sql) : []), [shown.ast, shown.sql]);
  const findings = useMemo(() => findingsOf(shown), [shown]);
  const board = useMemo(() => (shown.board ? boardRows(shown.board, shown.dialect, facts?.functions ?? []) : null), [shown, facts]);
  const counts = useMemo(() => (board ? countBoard(board) : null), [board]);
  const comments = useMemo(() => hasComments(shown.sql), [shown.sql]);
  const notes = useMemo(() => notesOf(answers, problem ? [] : findings, rows), [answers, problem, findings, rows]);
  const pieces = useMemo(() => {
    if (empty) return [{ text: "Write or paste any SQL to see what it touches, where it runs and what is wrong with it." }];
    if (answers.problem) return problemHeadline(answers);
    return facts ? headline(shown, facts, counts) : [];
  }, [empty, answers, shown, facts, counts]);

  const errorMarker = useMemo<EditorErrorMarker | null>(
    () => (answers.problem?.span ? { source: answers.sql, span: answers.problem.span } : null),
    [answers],
  );
  const highlighter = useMemo<HighlightSource | null>(
    () => (api ? async (text: string) => (await api.highlight(text, dialect)).spans : null),
    [api, dialect],
  );
  // The place of the cursor in the tree, unless the tree is for other SQL than the editor holds.
  const treeCaret = useMemo(() => (caret && caret.text() === shown.sql ? caret.offset : null), [caret, shown.sql]);

  /** The dialect of every version the page put in the editor, for when Ctrl+Z brings one back. */
  const dialectOf = useRef(new Map<string, string>());
  const handleChange = useCallback((value: string) => {
    touched.current = true;
    const known = dialectOf.current.get(value);
    if (known) setDialect(known);
    setSql(value);
    setLink(null);
    setReplaced(null);
    setDamaged(false);
  }, []);
  const handleCaret = useCallback((text: () => string, offset: number) => {
    setCaret({ text, offset });
  }, []);
  // Runs on every pointer move over the tree, so the same words again change nothing.
  const handleLink = useCallback((range: SqlRange | null) => {
    setLink((prev) => (prev?.from === range?.from && prev?.to === range?.to ? prev : range));
  }, []);
  const handleReveal = useCallback((line: number, column: number) => {
    setReveal({ line, column });
  }, []);

  const stageRef = useRef<HTMLDivElement>(null);
  /** The pressed button may be gone after the change, so the keyboard goes to the editor, and a phone scrolls there. */
  const showEditor = useCallback(() => {
    const stage = stageRef.current;
    if (!stage) return;
    if (stage.getBoundingClientRect().top < 0) stage.scrollIntoView({ block: "start", behavior: "instant" });
    // Focus in the editor would open a phone's keyboard over the answer.
    const target = stage.querySelector<HTMLElement>(matchMedia("(pointer: coarse)").matches ? "section" : ".cm-content");
    target?.focus({ preventScroll: true });
  }, []);

  /** Puts other SQL in the editor. `same` says it is the same query in another form. */
  const put = useCallback((next: Draft, same: boolean) => {
    touched.current = true;
    dialectOf.current.set(sql, dialect).set(next.sql, next.dialect);
    setGlide(same);
    setSql(next.sql);
    setDialect(next.dialect);
    setCaret(null);
    setLink(null);
    setDamaged(false);
  }, [sql, dialect]);
  const replace = useCallback((next: Draft, same = true) => {
    setReplaced((prev) => prev ?? { sql, dialect });
    put(next, same);
    if (same) showEditor();
  }, [sql, dialect, put, showEditor]);
  const undo = () => {
    if (!replaced) return;
    setReplaced(null);
    put(replaced, true);
    showEditor();
  };
  const handleUse = useCallback((converted: string, to: string) => {
    replace({ sql: converted, dialect: to });
  }, [replace]);

  // What follows an opened or closed row moves with the rows.
  const noteRef = useRef<HTMLParagraphElement>(null);
  const belowRef = useRef<HTMLDivElement>(null);
  const tops = useRef<number[] | null>(null);
  const handleOpen = useCallback((next: BoardDialect | null) => {
    tops.current = [noteRef, belowRef].map((r) => r.current?.getBoundingClientRect().top ?? 0);
    setOpen(next);
  }, []);
  useLayoutEffect(() => {
    const before = tops.current;
    tops.current = null;
    if (!before || reducedMotion()) return;
    const easing = getComputedStyle(document.documentElement).getPropertyValue("--ease-spring").trim() || "ease-out";
    [noteRef, belowRef].forEach((r, i) => {
      const by = before[i] - (r.current?.getBoundingClientRect().top ?? 0);
      if (Math.abs(by) > 0.5) r.current?.animate({ transform: [`translateY(${by}px)`, "none"] }, { duration: MOVE * 1000, easing });
    });
  }, [open]);

  const activeExample = EXAMPLES.find((e) => e.sql === sql);
  const loadExample = (example: Example) => {
    // Going from example to example loses nothing worth restoring.
    if (activeExample) {
      setReplaced(null);
      put(example, false);
    } else replace(example, false);
  };

  // Until the visitor uses the tool, the page scroll goes through the examples.
  const track = useRef<HTMLDivElement>(null);
  const held = useRef<HTMLDivElement>(null);
  const go = useScrollSteps(track, held, {
    count: EXAMPLES.length,
    top: 72,
    onStep: (i) => {
      const next = EXAMPLES[i];
      if (own || next.sql === sql) return;
      setGlide(false);
      setSql(next.sql);
      setDialect(next.dialect);
      setCaret(null);
      setLink(null);
    },
  });
  const pickExample = (example: Example, i: number) => {
    if (own) loadExample(example);
    else go(i);
  };
  // The room for scrolling through the examples goes away without anything moving on the screen.
  useLayoutEffect(() => {
    const el = track.current;
    const pin = held.current;
    if (!own || !el || !pin) return;
    const from = pin.getBoundingClientRect().top;
    const below = el.getBoundingClientRect().bottom;
    const passed = below < 0;
    el.setAttribute("data-own", "");
    const by = passed ? el.getBoundingClientRect().bottom - below : pin.getBoundingClientRect().top - from;
    if (Math.abs(by) > 0.5) window.scrollBy({ top: by, behavior: "instant" });
  }, [own]);

  const tidy = answers.formatted !== null && answers.sql === sql && answers.formatted.trim() !== sql.trim() ? answers.formatted : null;
  const shareLink = () => location.origin + location.pathname + toFragment({ sql, dialect });
  const tooLong = sql.length > MAX_LINK;

  let status: string;
  if (loadError) status = "The parser didn't load. Refresh to try again";
  else if (!wanted) status = "Parsed";
  else if (!ready) status = progress < 1 ? `Loading the parser, ${Math.round(progress * 100)}%` : "Starting the parser";
  else if (damaged) status = "That link was damaged, so this is an example";
  else if (empty) status = "Parser ready";
  else if (problem) status = "Not parsed";
  else status = shown.us === null ? "Parsed" : `Parsed in ${formatDuration(shown.us)}`;

  const target = open && open !== dialect ? open : (BOARD.find((d) => d !== dialect) ?? "postgresql");
  const plain = pieces.map((p) => p.text).join("");

  return (
    <div>
      <Announcer text={plain} />
      <div ref={track} className="scroll-track pg-try" style={{ "--count": EXAMPLES.length } as CSSProperties}>
      <div ref={held} className="scroll-pin">
      <div>
        <Headline pieces={pieces} />
        <ExampleChips active={activeExample} scrolled={!own} onPick={pickExample} />
      </div>

      <div
        ref={stageRef}
        onClickCapture={takeOver}
        onFocusCapture={takeOver}
        className="pg-stage mt-3 grid overflow-hidden lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]"
      >
        <section aria-label="Your SQL" tabIndex={-1} className="flex min-w-0 flex-col border-border outline-none max-lg:border-b lg:border-r">
          <div className="flex min-h-12 flex-wrap items-center justify-between gap-x-2 border-b border-border pl-4 pr-2">
            <label className="flex items-center gap-1 max-sm:-ml-2 text-sm text-fg-muted">
              <span className="max-sm:sr-only">Written in</span>
              <span className="relative">
                {/* A native select, so phones show their own picker. */}
                <select
                  id="dialect-select"
                  value={dialect}
                  onChange={(e) => {
                    setDialect(e.target.value);
                  }}
                  className="min-h-9 cursor-pointer appearance-none rounded-lg bg-transparent py-1 pl-2 pr-7 text-sm font-medium text-fg hover:bg-fg/[0.07] pointer-coarse:min-h-11 pointer-coarse:text-base"
                >
                  {DIALECTS.map((d) => (
                    <option key={d.value} value={d.value} className="bg-bg-overlay">
                      {d.label}
                    </option>
                  ))}
                </select>
                <svg className="pointer-events-none absolute right-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M6 9l6 6 6-6" />
                </svg>
              </span>
            </label>
            <div className="flex flex-wrap items-center">
              {replaced && (
                <button type="button" onClick={undo} className={`${PANE_ACTION} text-accent`}>
                  Undo
                </button>
              )}
              {(tidy !== null || !replaced) && <button
                type="button"
                aria-disabled={tidy === null}
                onClick={() => {
                  if (tidy !== null) replace({ sql: tidy, dialect });
                }}
                className={`${PANE_ACTION} aria-disabled:pointer-events-none aria-disabled:opacity-50`}
              >
                Tidy up
              </button>}
              {!empty && !tooLong && <CopyAction text={shareLink} label="Copy link. The query is kept in the link and is not sent to a server.">Copy link</CopyAction>}
            </div>
          </div>
          <div className="pg-editor min-h-[13rem] py-2">
            {inBrowser ? (
              <Suspense fallback={<StaticEditor sql={sql} />}>
                <Editor
                  value={sql}
                  onChange={handleChange}
                  placeholder="Type or paste SQL"
                  minHeight="12rem"
                  wrap
                  errorMarker={errorMarker}
                  notes={notes}
                  highlighter={highlighter}
                  link={link}
                  onCaret={handleCaret}
                  reveal={reveal}
                  glide={glide}
                />
              </Suspense>
            ) : (
              <StaticEditor sql={sql} />
            )}
          </div>
          <p className="border-y border-border px-4 py-2.5 text-xs tabular-nums text-fg-muted">{status}. Your SQL stays on this device.</p>
          <div className="max-h-[30rem] flex-1 overflow-y-auto overscroll-x-contain px-4 pb-2 pt-3">
            <h2 className="mb-1.5 text-sm font-medium tracking-normal text-fg">Worth fixing</h2>
            {problem ? (
              <SyntaxError
                problem={problem}
                dialect={dialect}
                onReveal={handleReveal}
                onFix={(fixed) => {
                  replace({ sql: fixed, dialect });
                }}
                onDialect={(d) => {
                  setDialect(d);
                  showEditor();
                }}
              />
            ) : empty ? (
              <p className="text-sm text-fg-muted">Nothing to check yet.</p>
            ) : (
              <Findings findings={findings} onReveal={handleReveal} />
            )}
          </div>
        </section>

        <section aria-label="In other databases" className="pg-answers flex min-w-0 flex-col" data-old={old || undefined}>
          <div className="flex min-h-12 items-center border-b border-border px-4">
            <h2 className="text-sm font-medium tracking-normal text-fg">{old ? "The last valid query, in every dialect" : "In every dialect"}</h2>
          </div>
          <div>
            {board ? (
              <DialectBoard rows={board} open={open} onOpen={handleOpen} onUse={handleUse} />
            ) : (
              <p className="p-4 text-sm text-fg-muted">Converting to eight dialects</p>
            )}
          </div>
          <p ref={noteRef} className="border-t border-border px-4 py-2.5 text-xs text-fg-muted">Checked by the parser, not run on a database.{comments && " Converting leaves out comments."}</p>
        </section>
      </div>

      </div>
      </div>

      <div ref={belowRef} className="mt-10 space-y-16">
        <div className="pg-answers min-w-0" data-old={old || undefined} onClickCapture={takeOver}>
          <Panel
            title="What the parser sees"
            old={old}
            actions={
              shown.ast && (
                <>
                  {highlighter && <SaveGif ast={shown.ast} sql={shown.sql} dialect={dialectLabel(shown.dialect)} highlight={highlighter} />}
                  <CopyAction text={() => JSON.stringify(shown.ast, null, 2)} label="Copy the syntax tree as JSON">JSON</CopyAction>
                </>
              )
            }
          >
            <div className="grid gap-x-12 gap-y-3 lg:grid-cols-[18rem_minmax(0,1fr)]">
            {facts && (
              <dl className="reveal space-y-1 text-sm">
                <FactRow label="Tables" values={[...new Set([...facts.reads, ...facts.writes, ...facts.creates, ...facts.drops])]} />
                <FactRow label="Columns" values={facts.columns} />
                <FactRow label="Functions" values={facts.functions} />
              </dl>
            )}
            <div className="reveal">
              <Outline rows={rows} caret={treeCaret} onLink={handleLink} />
            </div>
            </div>
          </Panel>
        </div>
        <div className="pg-answers min-w-0" data-old={old || undefined}>
          <GoCode sql={shown.sql} dialect={shown.dialect} target={target} old={old} />
        </div>
      </div>
    </div>
  );
}
