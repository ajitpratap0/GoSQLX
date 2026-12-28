'use client';

import { useRef, useState, type CSSProperties } from 'react';
import demos from '@/generated/home-demos.json';
import { SectionHeading } from '@/components/home/SectionHeading';
import { useReplayOnView } from '@/components/ui/useReplayOnView';

type Stage = 'text' | 'tokens' | 'tree';

const { sql, tokens, ast } = demos.parse;
const select = ast.Statements[0];
const where = select.Where;

/**
 * Where each token lands in the tree: x in percent of the stage, y in rem.
 * Node names are read from the generated AST, so a changed tree shape fails
 * the type check instead of leaving a wrong picture on the page.
 */
const TREE: { x: number; y: number; node?: string }[] = [
  { x: 50, y: 2, node: select.node_type },
  { x: 14, y: 9, node: select.Columns[0].node_type },
  { x: 42, y: 9 },
  { x: 42, y: 9, node: select.From[0].node_type },
  { x: 76, y: 9 },
  { x: 64, y: 16, node: where.Left.node_type },
  { x: 76, y: 9, node: where.node_type },
  { x: 87, y: 16, node: where.Right.node_type },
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

const STEPS: { id: Stage; title: string; detail: string }[] = [
  { id: 'text', title: 'SQL text', detail: `${sql.length} bytes, read in place.` },
  { id: 'tokens', title: 'Tokens', detail: `The tokenizer marks ${tokens.length} tokens, each with its position in the text.` },
  { id: 'tree', title: 'Syntax tree', detail: 'The parser arranges them into typed Go nodes you can walk, change and print.' },
];

export function ParsePipeline() {
  const [stage, setStage] = useState<Stage>('tree');
  const stageRef = useRef<HTMLDivElement>(null);
  const timers = useRef<ReturnType<typeof setTimeout>[]>([]);

  const stop = () => {
    timers.current.forEach(clearTimeout);
    timers.current = [];
  };

  useReplayOnView(
    stageRef,
    () => {
      setStage('text');
    },
    () => {
      timers.current = [
        setTimeout(setStage, 600, 'tokens'),
        setTimeout(setStage, 2200, 'tree'),
      ];
      return stop;
    },
  );

  return (
    <section aria-labelledby="pipeline-heading" className="home-section">
      <div className="home-width">
        <SectionHeading id="pipeline-heading" title="From SQL text to a tree you can use">
          This is what one <code className="text-[0.9em]">gosqlx.Parse</code> call does to a query.
        </SectionHeading>

        <div className="mt-10 grid gap-6 lg:grid-cols-[18rem_1fr] lg:gap-10">
          <ol className="grid content-start gap-1 max-lg:grid-cols-3" aria-label="Parsing stages">
            {STEPS.map((step) => (
              <li key={step.id}>
                <button
                  type="button"
                  aria-current={stage === step.id ? 'step' : undefined}
                  onClick={() => {
                    stop();
                    setStage(step.id);
                  }}
                  className={`h-full min-h-11 w-full border-t-2 px-1 py-3 text-left transition-colors duration-300 lg:border-l-2 lg:border-t-0 lg:px-5 lg:py-4 ${
                    stage === step.id ? 'border-brand text-fg' : 'border-fg/10 text-fg-muted hover:border-fg/30 hover:text-fg'
                  }`}
                >
                  <span className="block text-sm font-semibold lg:text-base">{step.title}</span>
                  <span className="mt-1 hidden text-sm text-fg-muted lg:block">{step.detail}</span>
                </button>
              </li>
            ))}
          </ol>

          <div className="min-w-0">
            <p className="mb-4 min-h-10 text-sm text-fg-muted lg:hidden">{STEPS.find((s) => s.id === stage)?.detail}</p>
            <div
              ref={stageRef}
              data-stage={stage}
              className="parse-stage"
              role="img"
              aria-label={`${sql} is split into ${tokens.length} tokens, then parsed into a ${select.node_type} with a column (name), a table (users) and a condition (age > 18).`}
            >
              <div className="parse-branches">
                <svg className="absolute inset-0 h-full w-full text-fg-subtle" aria-hidden="true">
                  {BRANCHES.map(([from, to, field]) => (
                    <line
                      key={field}
                      x1={`${TREE[from].x}%`}
                      y1={`${TREE[from].y + 2.8}rem`}
                      x2={`${TREE[to].x}%`}
                      y2={`${TREE[to].y - 1.1}rem`}
                      stroke="currentColor"
                      strokeOpacity="0.6"
                    />
                  ))}
                </svg>
                {BRANCHES.map(([from, to, field]) => (
                  <span
                    key={field}
                    className="absolute -translate-x-1/2 -translate-y-1/2 bg-bg px-1 font-mono text-[0.625rem] text-fg-muted md:text-xs"
                    style={{
                      left: `${(TREE[from].x + TREE[to].x) / 2}%`,
                      top: `${(TREE[from].y + TREE[to].y + 1.7) / 2}rem`,
                    }}
                  >
                    {field}
                  </span>
                ))}
              </div>

              {tokens.map((token, i) => (
                <span
                  key={token.start}
                  className="parse-token"
                  data-kind={KIND[token.type] ?? 'keyword'}
                  data-absorbed={TREE[i].node ? undefined : ''}
                  style={{
                    '--i': i,
                    '--mid': token.start + token.text.length / 2 - sql.length / 2,
                    '--order': i - (tokens.length - 1) / 2,
                    '--x': TREE[i].x,
                    '--y': TREE[i].y,
                  } as CSSProperties}
                >
                  <span className="parse-text">{token.text}</span>
                  <span className="parse-caption" data-for="tokens" data-low={i % 2 ? '' : undefined}>{token.type}</span>
                  {TREE[i].node && <span className="parse-caption" data-for="tree">{TREE[i].node}</span>}
                </span>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
