'use client';

import { useRef, useState, type CSSProperties } from 'react';
import demos from '@/generated/home-demos.json';
import { SectionHeading } from '@/components/home/SectionHeading';
import { StepTimer } from '@/components/ui/StepTimer';
import { useInView } from '@/components/ui/useInView';
import { useScrollProgress } from '@/components/ui/useScrollProgress';

type Stage = 'text' | 'tokens' | 'tree';

const { sql, tokens, ast } = demos.parse;
const select = ast.Statements[0];
const where = select.Where;

/**
 * Where each token lands in the tree: x and y in percent of the stage.
 * Node names are read from the generated AST, so a changed tree shape fails
 * the type check instead of leaving a wrong picture on the page.
 */
const TREE: { x: number; y: number; node?: string }[] = [
  { x: 50, y: 10, node: select.node_type },
  { x: 14, y: 45, node: select.Columns[0].node_type },
  { x: 42, y: 45 },
  { x: 42, y: 45, node: select.From[0].node_type },
  { x: 76, y: 45 },
  { x: 64, y: 80, node: where.Left.node_type },
  { x: 76, y: 45, node: where.node_type },
  { x: 87, y: 80, node: where.Right.node_type },
];

/** Branches as [parent token, child token, AST field name]. */
const BRANCHES: [number, number, string][] = [
  [0, 1, 'Columns'],
  [0, 3, 'From'],
  [0, 6, 'Where'],
  [6, 5, 'Left'],
  [6, 7, 'Right'],
];

const KIND: Partial<Record<string, string>> = { IDENTIFIER: 'name', NUMBER: 'number', GT: 'operator' };

/**
 * `at` is the progress a click goes to. A stage is current from `from`,
 * and its rule fills over the next `span`. They match the timing in globals.css.
 */
const STEPS: { id: Stage; title: string; detail: string; at: number; from: number; span: number }[] = [
  { id: 'text', title: 'SQL text', detail: `${sql.length} bytes, read in place.`, at: 0, from: 0, span: 0.12 },
  { id: 'tokens', title: 'Tokens', detail: `The tokenizer marks ${tokens.length} tokens, each with its position in the text.`, at: 0.455, from: 0.12, span: 0.4 },
  { id: 'tree', title: 'Syntax tree', detail: 'The parser arranges them into typed Go nodes you can walk, change and print.', at: 1, from: 0.52, span: 0.45 },
];

/** Scrolling plays the demo. Where the page comes to rest halfway, it goes on by itself after a pause to read. */
const PAUSE = 1.6;
/** Softer than a click, so that the tree is seen to grow. */
const GROW = 5;

/** What a token is at each stage, in words. */
function describe(i: number) {
  const token = tokens[i];
  const place = `${token.text} is the ${token.type} token at byte ${token.start}`;
  const branch = BRANCHES.find(([, to]) => to === i);
  if (i === 0) return `${place}, and the root of the tree: ${TREE[i].node ?? ''}.`;
  if (!branch) return `${place}. It names the branch below it, so it has no node of its own.`;
  return `${place}. In the tree it is ${branch[2]}: ${TREE[i].node ?? ''}.`;
}

export function ParsePipeline() {
  const [stage, setStage] = useState<Stage>('tree');
  const [token, setToken] = useState<number | null>(null);
  const [done, setDone] = useState(true);
  const [playing, setPlaying] = useState(true);
  const demo = useRef<HTMLDivElement>(null);
  useInView(demo);
  const seek = useScrollProgress(demo, {
    steps: true,
    onProgress: (_, goal) => {
      setStage((STEPS.findLast((s) => goal >= s.from) ?? STEPS[0]).id);
      setDone(goal > 0.99);
    },
  });
  const step = STEPS.find((s) => s.id === stage) ?? STEPS[0];

  return (
    <section aria-labelledby="pipeline-heading" className="home-section">
      <div className="home-width">
        <SectionHeading id="pipeline-heading" title="From SQL text to a tree you can use">
          This is what one <code className="text-[0.9em]">gosqlx.Parse</code> call does to a query.
        </SectionHeading>

        <div ref={demo} className="reveal mt-10 grid gap-4 lg:grid-cols-[18rem_1fr] lg:gap-16">
          <ol className="grid max-lg:content-start max-lg:grid-cols-3" aria-label="Parsing stages">
            {STEPS.map((s) => (
              <li key={s.id}>
                <button
                  type="button"
                  aria-current={stage === s.id ? 'step' : undefined}
                  onClick={() => {
                    setPlaying(false);
                    seek(s.at);
                  }}
                  className={`relative h-full min-h-11 w-full px-1 py-3 text-left transition-colors lg:px-5 lg:py-4 ${
                    stage === s.id ? 'text-fg' : 'text-fg-muted hover:text-fg'
                  }`}
                >
                  <span aria-hidden="true" className="absolute left-0 top-0 h-0.5 w-full bg-fg/10 lg:h-full lg:w-0.5">
                    <span
                      className="parse-step-fill block h-full w-full origin-top-left bg-brand"
                      style={{ '--from': s.from, '--span': s.span } as CSSProperties}
                    />
                  </span>
                  <span className="block text-sm font-semibold lg:text-base">{s.title}</span>
                  <span className="mt-1 hidden text-sm text-fg-muted lg:block">{s.detail}</span>
                </button>
              </li>
            ))}
          </ol>

          <div className="min-w-0">
            <div
              className="parse-stage"
              role="img"
              aria-label={`${sql} is split into ${tokens.length} tokens, then parsed into a ${select.node_type} with a column (name), a table (users) and a condition (age > 18).`}
              onPointerLeave={() => {
                setToken(null);
              }}
            >
              <div className="parse-branches">
                <svg className="absolute inset-0 h-full w-full text-fg-subtle" aria-hidden="true">
                  {BRANCHES.map(([from, to, field]) => (
                    <line
                      key={field}
                      x1={`${TREE[from].x}%`}
                      y1={`${TREE[from].y + 14}%`}
                      x2={`${TREE[to].x}%`}
                      y2={`${TREE[to].y - 5.5}%`}
                      stroke={to === token ? 'var(--brand)' : 'currentColor'}
                      strokeWidth={to === token ? 2 : 1}
                      strokeOpacity={to === token ? 1 : 0.6}
                    />
                  ))}
                </svg>
                {BRANCHES.map(([from, to, field]) => (
                  <span
                    key={field}
                    className="absolute -translate-x-1/2 -translate-y-1/2 bg-bg px-1 font-mono text-[0.625rem] text-fg-muted md:text-xs"
                    style={{
                      left: `${(TREE[from].x + TREE[to].x) / 2}%`,
                      top: `${(TREE[from].y + TREE[to].y + 8.5) / 2}%`,
                    }}
                  >
                    {field}
                  </span>
                ))}
              </div>

              {tokens.map((t, i) => (
                <span
                  key={t.start}
                  className="parse-token"
                  data-kind={KIND[t.type] ?? 'keyword'}
                  data-absorbed={TREE[i].node ? undefined : ''}
                  data-on={token === i ? '' : undefined}
                  // Not `enter`: that also fires when a token slides under a resting pointer.
                  onPointerMove={() => {
                    setToken(i);
                  }}
                  style={{
                    '--i': i,
                    '--mid': t.start + t.text.length / 2 - sql.length / 2,
                    '--order': i - (tokens.length - 1) / 2,
                    '--x': TREE[i].x,
                    '--y': TREE[i].y,
                  } as CSSProperties}
                >
                  <span className="parse-text">{t.text}</span>
                  <span className="parse-caption" data-for="tokens" data-low={i % 2 ? '' : undefined}>{t.type}</span>
                  {TREE[i].node && <span className="parse-caption" data-for="tree">{TREE[i].node}</span>}
                </span>
              ))}
            </div>
            <p className="min-h-10 lg:-mb-5 text-sm text-fg-muted">
              {token !== null ? describe(token) : (
                <>
                  <span className="lg:hidden">{step.detail}</span>
                  <span className="hidden lg:inline">Point at a token to trace it from the text into the tree.</span>
                </>
              )}
            </p>
            {playing && !done && (
              <StepTimer
                key={stage}
                seconds={PAUSE}
                onDone={() => {
                  seek(stage === 'text' ? STEPS[1].at : 1, GROW);
                  if (stage !== 'text') setPlaying(false);
                }}
              />
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
