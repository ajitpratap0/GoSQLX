'use client';
import { type CSSProperties, useState, useEffect, useCallback, useRef } from 'react';
import Link from 'next/link';
import sample from '@/generated/sample-ast.json';
import { highlightSql } from '@/lib/sql-highlight';
import { useWasm, type GoSQLXApi } from '@/components/playground/WasmLoader';
import type { LintData } from '@/components/playground/bridgeTypes';

// Query, formatted SQL and AST are generated from sample.sql by the real
// parser and formatter (scripts/gen-sample-ast), so the demo shows real output
// before WASM loads.
const SAMPLE_SQL = sample.sql;
const SAMPLE_FORMATTED = sample.formatted;

const DIALECTS = [
  { value: 'generic', label: 'Generic' },
  { value: 'postgresql', label: 'PostgreSQL' },
  { value: 'mysql', label: 'MySQL' },
  { value: 'sqlserver', label: 'SQL Server' },
  { value: 'snowflake', label: 'Snowflake' },
  { value: 'clickhouse', label: 'ClickHouse' },
];

type TabId = 'format' | 'tree' | 'lint';

const TABS: { id: TabId; label: string }[] = [
  { id: 'format', label: 'Formatted' },
  { id: 'tree', label: 'Tree' },
  { id: 'lint', label: 'Lint' },
];

function formatDuration(us: number): string {
  if (us < 1000) return `${us.toFixed(1)}\u00B5s`;
  return `${(us / 1000).toFixed(2)}ms`;
}

/**
 * AST JSON v1 already omits zero-valued fields, and every value it emits is
 * meaningful (an empty string literal, a false flag set through an interface),
 * so the Tree tab shows the document as is.
 */
function treeText(ast: unknown): string {
  return JSON.stringify(ast ?? {}, null, 2);
}

const STATEMENT_KEYWORDS = [
  'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'MERGE', 'CREATE', 'ALTER', 'DROP',
  'TRUNCATE', 'WITH', 'VALUES', 'EXPLAIN', 'SHOW', 'DESCRIBE', 'GRANT', 'REVOKE',
];

/** Statement-type chip for a query the parser accepted, e.g. "SELECT" or "3 statements". */
function statementLabel(sql: string, ast: unknown): string | null {
  const stmts = (ast as { Statements?: unknown[] } | null)?.Statements;
  const count = Array.isArray(stmts) ? stmts.length : 0;
  if (count === 0) return null;
  if (count > 1) return `${count} statements`;
  const stripped = sql.replace(/--[^\n]*|\/\*[\s\S]*?\*\//g, ' ').trimStart();
  const first = stripped.match(/^[A-Za-z]+/)?.[0]?.toUpperCase();
  if (!first || !STATEMENT_KEYWORDS.includes(first)) return 'statement';
  return first === 'WITH' ? 'WITH (CTE)' : first;
}

const SAMPLE_TREE = treeText(sample.ast);
const SAMPLE_STATEMENT = statementLabel(SAMPLE_SQL, sample.ast);

interface DemoResult {
  output: string;
  error: string | null;
  /** Time spent in the WASM parse call only, in microseconds. */
  parseUs: number | null;
  statement: string | null;
}

async function runDemo(api: GoSQLXApi, sql: string, dialect: string, tab: TabId): Promise<DemoResult> {
  let ast: unknown;
  let parseUs: number;
  try {
    ({ result: ast, us: parseUs } = await api.parseTimed(sql, dialect));
  } catch (e: unknown) {
    return { output: '', error: e instanceof Error ? e.message : String(e), parseUs: null, statement: null };
  }
  const statement = statementLabel(sql, ast);
  try {
    if (tab === 'tree') return { output: treeText(ast), error: null, parseUs, statement };
    if (tab === 'format') {
      const f = await api.format(sql, dialect);
      const text = typeof f === 'string' ? f : (f as { result?: string }).result ?? '';
      return { output: text, error: null, parseUs, statement };
    }
    const lint = (await api.lint(sql, dialect)) as LintData;
    if (lint?.error) return { output: '', error: lint.error, parseUs, statement };
    const violations = lint?.violations ?? [];
    const output = violations.length === 0
      ? 'No lint violations found.'
      : violations
          .map((v) => `${v.rule} ${v.severity.toUpperCase()}${v.line > 0 ? ` ${v.line}:${v.column}` : ''}  ${v.message}`)
          .join('\n');
    return { output, error: null, parseUs, statement };
  } catch (e: unknown) {
    return { output: '', error: e instanceof Error ? e.message : String(e), parseUs, statement };
  }
}

function Chip({ children }: { children: React.ReactNode }) {
  return (
    <span className="inline-flex items-center rounded-full border border-fg/[0.08] bg-fg/[0.04] px-2 py-0.5 text-[11px] font-mono text-fg-muted whitespace-nowrap">
      {children}
    </span>
  );
}

export function MiniPlayground() {
  // WASM is deferred until the user shows intent (focus, click, or tab/dialect change).
  const [wasmRequested, setWasmRequested] = useState(false);
  const requestWasm = useCallback(() => setWasmRequested(true), []);
  const { loading, ready, api, progress } = useWasm(wasmRequested);
  const [sql, setSql] = useState(SAMPLE_SQL);
  const [dialect, setDialect] = useState('generic');
  const [activeTab, setActiveTab] = useState<TabId>('format');
  // The first output is the page's largest text, so it must paint without a fade.
  const [switched, setSwitched] = useState(false);
  const selectTab = (tab: TabId) => {
    setActiveTab(tab);
    setSwitched(true);
  };
  const [output, setOutput] = useState('');
  const [parseError, setParseError] = useState<string | null>(null);
  const [elapsed, setElapsed] = useState<number | null>(null);
  const [statement, setStatement] = useState<string | null>(SAMPLE_STATEMENT);
  const debounceRef = useRef<ReturnType<typeof setTimeout>>(null);
  // Only the latest request's result is shown; earlier ones may finish later.
  const requestRef = useRef(0);

  const parse = useCallback(
    async (query: string, dial: string, tab: TabId) => {
      const request = ++requestRef.current;
      if (!api || !query.trim()) {
        setOutput('');
        setParseError(null);
        setElapsed(null);
        setStatement(null);
        return;
      }
      const res = await runDemo(api, query, dial, tab);
      if (request !== requestRef.current) return;
      setElapsed(res.parseUs);
      setStatement(res.statement);
      setParseError(res.error);
      setOutput(res.error ? '' : res.output);
    },
    [api],
  );

  // Parse on ready
  useEffect(() => {
    if (ready && api) void parse(sql, dialect, activeTab);
  }, [ready, api]); // eslint-disable-line react-hooks/exhaustive-deps

  // Re-parse on tab/dialect change (immediate)
  useEffect(() => {
    if (ready && api) void parse(sql, dialect, activeTab);
  }, [dialect, activeTab]); // eslint-disable-line react-hooks/exhaustive-deps

  // Debounced parse on SQL change
  const handleSqlChange = useCallback(
    (e: React.ChangeEvent<HTMLTextAreaElement>) => {
      const value = e.target.value;
      setSql(value);
      if (debounceRef.current) clearTimeout(debounceRef.current);
      debounceRef.current = setTimeout(() => {
        void parse(value, dialect, activeTab);
      }, 50);
    },
    [parse, dialect, activeTab],
  );

  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const onTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, i: number) => {
    const last = TABS.length - 1;
    let next: number | null = null;
    if (e.key === 'ArrowRight') next = i === last ? 0 : i + 1;
    else if (e.key === 'ArrowLeft') next = i === 0 ? last : i - 1;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = last;
    if (next === null) return;
    e.preventDefault();
    selectTab(TABS[next].id);
    tabRefs.current[next]?.focus();
  };
  const dialectLabel = DIALECTS.find((d) => d.value === dialect)?.label ?? dialect;
  // Before WASM is ready, show the precomputed output for the untouched sample.
  const precomputed = activeTab === 'format' ? SAMPLE_FORMATTED : activeTab === 'tree' ? SAMPLE_TREE : '';
  const shown = output || (!ready && sql === SAMPLE_SQL ? precomputed : '');
  const status = !wasmRequested
    ? 'Precomputed sample'
    : loading
      ? progress < 1
        ? `Loading... ${Math.round(progress * 100)}%`
        : 'Initializing...'
      : '';

  return (
    <div
      className="grid md:grid-cols-2 divide-y md:divide-y-0 divide-x-0 md:divide-x divide-fg/[0.06]"
      onFocusCapture={requestWasm}
      onPointerDownCapture={requestWasm}
    >
      {/* Left: SQL input */}
      <div className="text-left min-w-0 flex flex-col">
        <div className="flex items-center gap-2 px-4 py-2.5 border-b border-fg/[0.06]">
          <div className="flex gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-dot-red" />
            <span className="w-2.5 h-2.5 rounded-full bg-dot-yellow" />
            <span className="w-2.5 h-2.5 rounded-full bg-dot-green" />
          </div>
          <span className="text-xs text-fg-muted font-mono ml-2">query.sql</span>
          <div className="ml-auto flex items-center gap-1.5">
            <label htmlFor="mini-dialect" className="hidden sm:inline text-xs text-fg-muted font-mono">Dialect:</label>
            <select
              id="mini-dialect"
              value={dialect}
              onChange={(e) => setDialect(e.target.value)}
              aria-label="SQL dialect"
              className="bg-bg-overlay text-fg-muted text-xs rounded px-1.5 py-0.5 min-h-11 md:min-h-8 border border-fg/[0.06] focus:outline-none focus:border-accent/50 appearance-none cursor-pointer"
            >
              {DIALECTS.map((d) => (
                <option key={d.value} value={d.value}>{d.label}</option>
              ))}
            </select>
          </div>
        </div>
        {/* The editor fills whatever height the card has (the output pane is fixed height) */}
        <div className="relative flex-1 min-h-[200px] bg-code-bg">
          <textarea
            name="sql"
            value={sql}
            onChange={handleSqlChange}
            spellCheck={false}
            aria-label="SQL query input"
            className="absolute inset-0 h-full w-full p-4 text-[14px] leading-relaxed font-mono text-fg bg-transparent resize-none focus:outline-none focus:ring-2 focus:ring-accent/50 overflow-auto"
          />
          <div
            className="absolute right-0 top-0 bottom-0 w-8 bg-gradient-to-l from-code-bg to-transparent pointer-events-none md:hidden"
            aria-hidden="true"
          />
        </div>
      </div>

      {/* Right: output */}
      <div className="text-left min-w-0 flex flex-col">
        <div className="flex items-center gap-2 px-4 py-2.5 border-b border-fg/[0.06]">
          <div
            role="tablist"
            aria-label="Output format"
            className="relative grid shrink-0"
            style={{
              '--count': TABS.length,
              '--at': TABS.findIndex((tab) => tab.id === activeTab),
              gridTemplateColumns: 'repeat(var(--count), 1fr)',
            } as CSSProperties}
          >
            <span aria-hidden="true" className="marker marker-glide inset-y-0 rounded border border-accent/30 bg-accent/20" />
            {TABS.map((tab, i) => (
              <button
                key={tab.id}
                ref={(el) => {
                  tabRefs.current[i] = el;
                }}
                type="button"
                role="tab"
                id={`mini-tab-${tab.id}`}
                aria-selected={activeTab === tab.id}
                aria-controls="mini-output-panel"
                tabIndex={activeTab === tab.id ? 0 : -1}
                onClick={() => {
                  selectTab(tab.id);
                }}
                onKeyDown={(e) => onTabKeyDown(e, i)}
                className={`relative inline-flex items-center justify-center min-h-11 md:min-h-8 px-3 md:px-2 text-xs font-mono rounded transition-colors ${
                  activeTab === tab.id
                    ? 'text-accent'
                    : 'text-fg-muted hover:text-fg'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
          {status && <span className="ml-auto min-w-0 truncate max-sm:hidden text-xs font-mono text-fg-muted">{status}</span>}
        </div>
        <div className="flex flex-wrap items-center gap-1.5 px-4 py-2 border-b border-fg/[0.06]">
          {elapsed !== null && !parseError && (
            <Chip>
              <span className="text-brand">parsed in {formatDuration(elapsed)}</span>
            </Chip>
          )}
          <Chip>{dialectLabel}</Chip>
          {statement && !parseError && (ready || sql === SAMPLE_SQL) && <Chip>{statement}</Chip>}
        </div>
        <div
          role="tabpanel"
          id="mini-output-panel"
          aria-labelledby={`mini-tab-${activeTab}`}
          tabIndex={0}
          className="h-[260px] md:h-[320px] overflow-auto"
        >
          {parseError ? (
            <pre className="p-4 text-[14px] leading-relaxed font-mono whitespace-pre-wrap text-danger">
              {parseError}
            </pre>
          ) : (
            <pre className="p-4 text-[14px] leading-relaxed font-mono whitespace-pre-wrap text-fg">
              <code key={activeTab} className={switched ? 'swap-in block' : 'block'}>
                {activeTab === 'format'
                  ? highlightSql(shown).map((seg, i) => <span key={i} className={seg.cls}>{seg.text}</span>)
                  : shown}
              </code>
            </pre>
          )}
        </div>
        <div className="px-4 py-2 border-t border-fg/[0.06]">
          <Link
            href="/playground"
            className="link-arrow inline-flex min-h-11 md:min-h-8 items-center text-xs text-accent hover:underline font-medium"
          >
            Open Full Playground
          </Link>
        </div>
      </div>
    </div>
  );
}
