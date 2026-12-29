'use client';
import Link from "next/link";
import React, { useState, useEffect, useCallback, useMemo, useRef, Suspense } from "react";
import { pathAt, type SqlRange } from "./astLink";
import CopyAction from "./CopyAction";
import DialectSelect, { dialectLabel } from "./DialectSelect";
import { DEFAULT_SQL, EXAMPLES, type Example } from "./examples";
import { EmptyNotice } from "./ResultParts";
import { SplitHandle } from "./SplitHandle";
import { TabList } from "./TabList";
import type { TabId } from "./tabs";
import { useWasm, type GoSQLXApi } from "./WasmLoader";
import SqlEditor from "./SqlEditor";
import AstTab from "./AstTab";
import FormatTab, { type SqlOutputData } from "./FormatTab";
import LintTab from "./LintTab";
import TranspileTab from "./TranspileTab";
import type { AnalysisData, LintData } from "./bridgeTypes";
import type { EditorErrorMarker } from "./editorDiagnostics";
import type { HighlightSource } from "./editorHighlight";
import type { AstDocument, AstResult } from "./astJson";
import "./playground.css";
const AnalyzeTab = React.lazy(() => import("./AnalyzeTab"));

const INSTALL = "go get github.com/ajitpratap0/GoSQLX";

interface Results {
  /** The SQL these results were computed for. */
  source: string | null;
  /** SQL, dialect and transpile target these results were computed for. */
  inputKey: string | null;
  ast: AstResult | null;
  /** Time the parser took for ast, in microseconds. */
  parseUs: number | null;
  format: SqlOutputData;
  transpile: SqlOutputData;
  lint: LintData | null;
  analyze: AnalysisData | null;
}

type ResultKey = TabId;

const EMPTY_RESULTS: Results = {
  source: null,
  inputKey: null,
  ast: null,
  parseUs: null,
  format: null,
  transpile: null,
  lint: null,
  analyze: null,
};

function callFor(api: GoSQLXApi, key: ResultKey, query: string, dial: string, target: string): Promise<unknown> {
  switch (key) {
    case "ast":
      return api.parseTimed(query, dial);
    case "format":
      return api.format(query, dial);
    case "transpile":
      return api.transpile(query, dial, target);
    case "lint":
      return api.lint(query, dial);
    case "analyze":
      return api.analyze(query, dial);
  }
}

/** The result for key, or { error } when the call fails. */
async function computeResult(api: GoSQLXApi, key: ResultKey, query: string, dial: string, target: string): Promise<unknown> {
  try {
    return await callFor(api, key, query, dial, target);
  } catch (e: unknown) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

// Shown in the output panel while the parser downloads and starts. The
// editor is already usable, so the page renders it straight away instead of
// a full-page skeleton; that also keeps mounting the editor and rendering the
// first results in separate main-thread tasks.
function ParserLoading({ progress }: { progress: number }) {
  return (
    <div className="flex h-full min-h-48 flex-col items-center justify-center gap-3 p-6">
      <p className="text-sm text-fg-muted" role="status">
        {progress < 1 ? "Downloading the SQL parser" : "Starting the SQL parser"}
      </p>
      <div
        className="h-1 w-48 overflow-hidden rounded-full bg-fg/10 text-brand"
        role="progressbar"
        aria-valuenow={Math.round(progress * 100)}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="Download progress"
      >
        <div className="pg-meter h-full rounded-full bg-current" style={{ "--value": progress } as React.CSSProperties} />
      </div>
    </div>
  );
}

function formatDuration(us: number): string {
  return us < 1000 ? `${Math.round(us)} µs` : `${(us / 1000).toFixed(1)} ms`;
}

export default function Playground() {
  const { loading, ready, error, api, progress } = useWasm();
  const [sql, setSql] = useState(DEFAULT_SQL);
  const [dialect, setDialect] = useState("generic");
  const [transpileTarget, setTranspileTarget] = useState("postgresql");
  const [activeTab, setActiveTab] = useState<TabId>("ast");
  // The first result appears at once; later ones replace it with the shared swap.
  const [switched, setSwitched] = useState(false);
  const [computedResults, setResults] = useState<Results>(EMPTY_RESULTS);
  const resultsRef = useRef(computedResults);
  useEffect(() => {
    resultsRef.current = computedResults;
  }, [computedResults]);
  const [caret, setCaret] = useState<{ text: () => string; offset: number } | null>(null);
  const [link, setLink] = useState<SqlRange | null>(null);
  const [reveal, setReveal] = useState<{ line: number; column: number } | null>(null);
  // The visitor's own SQL, kept when an example replaces it.
  const [replaced, setReplaced] = useState<{ sql: string; dialect: string } | null>(null);
  const warmedUp = useRef(false);
  const results = sql.trim() ? computedResults : EMPTY_RESULTS;

  // The parser runs in a Web Worker (see WasmLoader). Compute only what is on
  // screen: the active tab, plus lint, whose parse error span marks the
  // editor; other tabs are computed when opened. New results are committed
  // together, so the previous output stays visible until they are ready, and
  // results for input that changed meanwhile are dropped.
  useEffect(() => {
    if (!ready || !api || !sql.trim()) return;

    const inputKey = JSON.stringify([sql, dialect, transpileTarget]);
    const current = resultsRef.current;
    const base = current.inputKey === inputKey ? current : { ...EMPTY_RESULTS, source: sql, inputKey };
    const wanted: ResultKey[] = activeTab === "lint" ? ["lint"] : [activeTab, "lint"];
    const pending = wanted.filter((key) => base[key] === null);
    if (pending.length === 0) return;

    let cancelled = false;
    (async () => {
      const computed: Partial<Record<keyof Results, unknown>> = {};
      // The first parse also compiles the WebAssembly code, so its time says nothing about the parser.
      if (!warmedUp.current && pending.includes("ast")) {
        await computeResult(api, "ast", sql, dialect, transpileTarget);
        if (cancelled) return;
        warmedUp.current = true;
      }
      for (const key of pending) {
        const value = await computeResult(api, key, sql, dialect, transpileTarget);
        if (cancelled) return;
        if (key === "ast" && value && typeof value === "object" && "us" in value) {
          const timed = value as Awaited<ReturnType<GoSQLXApi["parseTimed"]>>;
          computed.ast = timed.result;
          computed.parseUs = timed.us;
        } else {
          computed[key] = value;
        }
      }
      setResults((prev) => ({
        ...(prev.inputKey === inputKey ? prev : base),
        ...(computed as Partial<Results>),
      }));
    })();
    return () => {
      cancelled = true;
    };
  }, [ready, api, sql, dialect, transpileTarget, activeTab]);

  const handleSqlChange = useCallback((value: string) => {
    setSql(value);
    setLink(null);
  }, []);

  const handleCaret = useCallback((text: () => string, offset: number) => {
    setCaret({ text, offset });
  }, []);

  // Runs on every pointer move over the tree, so the same word again changes nothing.
  const handleLink = useCallback((range: SqlRange | null) => {
    setLink((prev) => (prev?.from === range?.from && prev?.to === range?.to ? prev : range));
  }, []);

  const handleReveal = useCallback((line: number, column: number) => {
    setReveal({ line, column });
  }, []);

  const activeExample = EXAMPLES.find((e) => e.sql === sql);

  const selectTab = (tab: TabId) => {
    setSwitched(true);
    setActiveTab(tab);
  };

  const loadExample = (example: Example) => {
    if (sql.trim() && !activeExample) setReplaced({ sql, dialect });
    handleSqlChange(example.sql);
    setCaret(null);
    setDialect(example.dialect);
    if (example.target) setTranspileTarget(example.target);
    selectTab(example.tab);
  };

  const restore = () => {
    if (!replaced) return;
    handleSqlChange(replaced.sql);
    setDialect(replaced.dialect);
    setReplaced(null);
  };

  // Lint and Analyze both parse the SQL and locate a parse error the same way.
  const errorSpan = results.lint?.parse_error_span ?? results.analyze?.parse_error_span;
  const errorMarker = useMemo<EditorErrorMarker | null>(
    () => (results.source !== null && errorSpan ? { source: results.source, span: errorSpan } : null),
    [results.source, errorSpan],
  );

  // GoSQLX highlighting in the selected dialect once the parser is loaded.
  const highlighter = useMemo<HighlightSource | null>(
    () => (api ? async (text: string) => (await api.highlight(text, dialect)).spans : null),
    [api, dialect],
  );

  const outputHighlighter = useMemo<HighlightSource | null>(
    () => (api ? async (text: string) => (await api.highlight(text, transpileTarget)).spans : null),
    [api, transpileTarget],
  );

  // The node at the cursor. Skipped while the tree is for other SQL than the editor holds.
  const activePath = useMemo(() => {
    const { ast, source } = results;
    if (activeTab !== "ast" || !caret || !ast || source === null || caret.text() !== source || !("version" in ast)) return null;
    return pathAt(ast as AstDocument, source, caret.offset);
  }, [results, caret, activeTab]);

  const gif = useMemo(
    () =>
      highlighter && results.source !== null
        ? {
            sql: results.source,
            dialect: dialectLabel(dialect),
            highlight: highlighter,
          }
        : null,
    [highlighter, results.source, dialect],
  );

  if (error) {
    return (
      <div className="flex items-center justify-center h-full bg-bg">
        <div className="max-w-md text-center space-y-4">
          <div className="w-12 h-12 rounded-full bg-danger/20 flex items-center justify-center mx-auto">
            <svg className="w-6 h-6 text-danger" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
            </svg>
          </div>
          <p className="text-danger font-medium">Failed to load SQL parser</p>
          <p className="text-fg-muted text-sm">{error.message}</p>
          <p className="text-fg-muted text-xs">Try refreshing the page to retry.</p>
        </div>
      </div>
    );
  }

  const lintCount = results.lint?.violations?.length ?? 0;

  let status: React.ReactNode;
  if (!ready) {
    status = "Loading parser";
  } else if (errorSpan) {
    status = (
      <button
        type="button"
        onClick={() => {
          handleReveal(errorSpan.line, errorSpan.column);
        }}
        className="pressable inline-flex min-h-8 items-center rounded-md px-2 text-danger hover:bg-danger/10 pointer-coarse:min-h-11"
      >
        Syntax error on line {errorSpan.line}
      </button>
    );
  } else if (results.lint?.parse_error) {
    status = <span className="text-danger">Syntax error</span>;
  } else if (results.source !== null) {
    status = results.parseUs === null ? "Valid SQL" : `Parsed in ${formatDuration(results.parseUs)}`;
  } else {
    status = "Parser ready";
  }

  return (
    <div className="pg-frame flex h-full flex-col rounded-xl border border-code-border bg-pane-bg">
      <div className="flex min-h-14 flex-wrap items-center justify-between gap-x-4 gap-y-1 border-b border-border px-4 py-2">
        <DialectSelect id="dialect-select" label="Dialect" value={dialect} onChange={setDialect} compact />
        <div className="text-sm tabular-nums text-fg-muted" role="status">{status}</div>
      </div>

      <div className="pg-panes flex min-h-0 flex-1 flex-col lg:flex-row">
        <section aria-label="SQL input" className="pg-input flex min-w-0 flex-col">
          <div className="pg-scroll-x flex min-h-12 items-center gap-1 overflow-x-auto border-b border-border px-2" role="group" aria-label="Example queries">
            {EXAMPLES.map((example) => (
              <button
                key={example.label}
                type="button"
                aria-pressed={example === activeExample}
                onClick={() => {
                  loadExample(example);
                }}
                className="pressable inline-flex min-h-8 shrink-0 items-center rounded-md px-2.5 text-sm text-fg-muted hover:bg-fg/[0.07] hover:text-fg aria-pressed:bg-fg/[0.08] aria-pressed:text-fg pointer-coarse:min-h-11"
              >
                {example.label}
              </button>
            ))}
            {replaced && (
              <button
                type="button"
                onClick={restore}
                className="pressable inline-flex min-h-8 shrink-0 items-center rounded-md px-2.5 text-sm text-accent hover:bg-fg/[0.07] pointer-coarse:min-h-11"
              >
                Back to my SQL
              </button>
            )}
          </div>
          <div className="pg-editor min-h-[14.25rem] flex-1 py-2 lg:min-h-0">
            <SqlEditor
              value={sql}
              onChange={handleSqlChange}
              placeholder="Type or paste SQL"
              minHeight="200px"
              errorMarker={errorMarker}
              highlighter={highlighter}
              link={link}
              onCaret={handleCaret}
              reveal={reveal}
            />
          </div>
        </section>

        <SplitHandle />

        <section aria-label="Result" className="flex min-w-0 flex-1 flex-col max-lg:border-t max-lg:border-border">
          <TabList active={activeTab} onSelect={selectTab} lintCount={lintCount} />
          <div
            className="min-h-96 flex-1 overflow-auto overscroll-x-contain lg:min-h-0"
            role="tabpanel"
            id="playground-panel"
            aria-labelledby={`tab-${activeTab}`}
            aria-busy={loading}
            tabIndex={0}
          >
            {loading && <ParserLoading progress={progress} />}
            {ready && (
              <div key={activeTab} className={`h-full ${switched ? "swap-in" : ""}`}>
                {activeTab === "ast" && (
                  <AstTab data={results.ast} gif={gif} link={{ sql: results.source ?? "", activePath, onLink: handleLink }} />
                )}
                {activeTab === "format" && <FormatTab data={results.format} highlighter={highlighter} />}
                {activeTab === "transpile" && (
                  <TranspileTab
                    data={results.transpile}
                    from={dialect}
                    to={transpileTarget}
                    onToChange={setTranspileTarget}
                    highlighter={outputHighlighter}
                  />
                )}
                {activeTab === "lint" && <LintTab data={results.lint} onReveal={handleReveal} />}
                {activeTab === "analyze" && (
                  <Suspense fallback={<EmptyNotice>Loading the analyzer</EmptyNotice>}>
                    <AnalyzeTab data={results.analyze} onReveal={handleReveal} />
                  </Suspense>
                )}
              </div>
            )}
          </div>
        </section>
      </div>

      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-border px-4 py-2 text-sm text-fg-muted">
        <span>Use it in Go</span>
        <code className="min-w-0 break-all font-mono text-xs text-fg">{INSTALL}</code>
        <span className="-ml-2.5"><CopyAction text={() => INSTALL} label="Copy install command" /></span>
        <Link
          href="/docs/getting-started/"
          className="link-arrow inline-flex min-h-8 items-center text-accent hover:underline pointer-coarse:min-h-11 sm:ml-auto"
        >
          Getting started
        </Link>
      </div>
    </div>
  );
}
