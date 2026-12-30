'use client';

import { useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react';
import { GlassCard } from '@/components/ui/GlassCard';
import { useScrollSteps } from '@/components/ui/useScrollSteps';
import { highlightGoLine } from '@/lib/go-highlight';

export type ApiExample = { id: string; label: string; code: string };

function renderCode(code: string) {
  return code.split('\n').map((line, idx) => (
    <div key={idx} className="flex">
      <span className="w-8 text-right text-fg-subtle select-none mr-4 shrink-0" aria-hidden="true">{idx + 1}</span>
      <span className="flex-1 whitespace-pre">
        {line === ''
          ? <>&nbsp;</>
          : highlightGoLine(line).map((seg, i) => (
              <span key={i} className={seg.cls}>{seg.text}</span>
            ))}
      </span>
    </div>
  ));
}

/** The section heading comes in as children, so it is not client code. */
export function CodeExamplesTabs({ examples, children }: { examples: ApiExample[]; children: ReactNode }) {
  const [active, setActive] = useState(0);
  const [switched, setSwitched] = useState(false);
  const track = useRef<HTMLDivElement>(null);
  const held = useRef<HTMLDivElement>(null);
  const go = useScrollSteps(track, held, {
    count: examples.length,
    onStep: (i) => {
      setActive(i);
      setSwitched(true);
    },
  });
  const longest = Math.max(...examples.map((ex) => ex.code.split('\n').length));
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const select = (i: number, focus = false) => {
    go(i);
    if (focus) tabRefs.current[i]?.focus({ preventScroll: true });
  };

  const onKeyDown = (e: KeyboardEvent<HTMLButtonElement>, i: number) => {
    const last = examples.length - 1;
    let next: number | null = null;
    if (e.key === 'ArrowRight') next = i === last ? 0 : i + 1;
    else if (e.key === 'ArrowLeft') next = i === 0 ? last : i - 1;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = last;
    if (next === null) return;
    e.preventDefault();
    select(next, true);
  };

  return (
    <div ref={track} className="scroll-track home-width" style={{ '--count': examples.length } as CSSProperties}>
      <div ref={held} className="scroll-pin grid gap-10 lg:grid-cols-[18rem_1fr] lg:gap-16">
        {children}
        <div data-pin-from className="min-w-0">
          <div
            role="tablist"
            aria-label="API examples"
            className="relative mb-4 grid max-w-xl"
            style={{ gridTemplateColumns: 'repeat(var(--count), 1fr)' }}
          >
            <span aria-hidden="true" className="marker bottom-0 h-0.5 bg-accent" />
            {examples.map((ex, i) => (
              <button
                key={ex.id}
                ref={(el) => {
                  tabRefs.current[i] = el;
                }}
                type="button"
                role="tab"
                id={`api-tab-${ex.id}`}
                aria-selected={active === i}
                aria-controls={`api-panel-${ex.id}`}
                tabIndex={active === i ? 0 : -1}
                onClick={() => select(i)}
                onKeyDown={(e) => onKeyDown(e, i)}
                className={`min-h-11 px-1 py-2 text-sm font-medium rounded-t-lg transition-colors ${
                  active === i ? 'text-fg' : 'text-fg-subtle hover:text-fg-muted'
                }`}
              >
                {ex.label}
              </button>
            ))}
          </div>
          <GlassCard className="p-0 overflow-hidden">
            <div className="flex items-center gap-2 px-4 py-3 border-b border-fg/[0.06]">
              <div aria-hidden="true" className="w-3 h-3 rounded-full bg-dot-red" />
              <div aria-hidden="true" className="w-3 h-3 rounded-full bg-dot-yellow" />
              <div aria-hidden="true" className="w-3 h-3 rounded-full bg-dot-green" />
              <span className="text-xs text-fg-subtle ml-2">main.go</span>
            </div>
            {examples.map((ex, i) => (
              <div
                key={ex.id}
                role="tabpanel"
                id={`api-panel-${ex.id}`}
                aria-labelledby={`api-tab-${ex.id}`}
                hidden={active !== i}
                tabIndex={0}
                // The longest example sets the height, so nothing moves between tabs.
                style={{ minHeight: `calc(${longest}lh + 2rem)` }}
                className="p-4 font-mono text-sm leading-relaxed [@media(max-height:740px)]:text-[0.6875rem]/[1.5] overflow-x-auto overscroll-x-contain"
              >
                {active === i && (
                  <div key={ex.id} className={switched ? 'swap-in' : undefined}>
                    {renderCode(ex.code)}
                  </div>
                )}
              </div>
            ))}
          </GlassCard>
        </div>
      </div>
    </div>
  );
}
