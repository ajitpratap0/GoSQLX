'use client';
import { useLayoutEffect, useRef, type KeyboardEvent } from "react";
import { reducedMotion } from "@/lib/motion";
import { TABS, type TabId } from "./tabs";

interface TabListProps {
  active: TabId;
  onSelect: (tab: TabId) => void;
  lintCount: number;
}

/** The output tabs. Arrow keys, Home and End move between them. */
export function TabList({ active, onSelect, lintCount }: TabListProps) {
  const listRef = useRef<HTMLDivElement>(null);

  // Moves the marker under the selected tab. Set as variables, so the marker is one
  // element that travels, and it follows when fonts or the lint count change the widths.
  useLayoutEffect(() => {
    const list = listRef.current;
    if (!list) return;
    const place = () => {
      const tab = list.querySelector<HTMLElement>('[aria-selected="true"]');
      if (!tab) return;
      list.style.setProperty("--tab-x", `${tab.offsetLeft}px`);
      list.style.setProperty("--tab-w", String(tab.offsetWidth));
    };
    place();
    // Bring a tab that is cut off at the edge fully into view, along the strip only.
    const selected = list.querySelector<HTMLElement>('[aria-selected="true"]');
    if (selected) {
      const left = Math.min(list.scrollLeft, selected.offsetLeft - 16);
      const right = selected.offsetLeft + selected.offsetWidth + 16 - list.clientWidth;
      list.scrollTo({ left: Math.max(left, right), behavior: reducedMotion() ? "auto" : "smooth" });
    }
    const observer = new ResizeObserver(place);
    for (const button of list.querySelectorAll('[role="tab"]')) observer.observe(button);
    return () => {
      observer.disconnect();
    };
  }, [active]);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const i = TABS.findIndex((t) => t.id === active);
    const next = { ArrowRight: (i + 1) % TABS.length, ArrowLeft: (i + TABS.length - 1) % TABS.length, Home: 0, End: TABS.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    onSelect(TABS[next].id);
    document.getElementById(`tab-${TABS[next].id}`)?.focus();
  };

  return (
    <div
      ref={listRef}
      role="tablist"
      aria-label="Result"
      onKeyDown={onKeyDown}
      className="pg-tabs pg-scroll-x flex min-h-12 shrink-0 overflow-x-auto border-b border-border bg-pane-bg px-2 max-lg:sticky max-lg:top-16 max-lg:z-10"
    >
      {TABS.map((tab) => (
        <button
          key={tab.id}
          id={`tab-${tab.id}`}
          type="button"
          role="tab"
          aria-selected={active === tab.id}
          aria-controls="playground-panel"
          tabIndex={active === tab.id ? 0 : -1}
          onClick={() => {
            onSelect(tab.id);
          }}
          className="inline-flex shrink-0 items-center gap-1.5 px-2 text-sm font-medium text-fg-muted transition-colors -outline-offset-2 hover:text-fg aria-selected:text-fg sm:px-3"
        >
          {tab.label}
          {tab.id === "lint" && lintCount > 0 && (
            <span className="rounded-full bg-warn/15 px-1.5 text-xs tabular-nums text-warn" aria-label={`${lintCount} found`}>
              {lintCount}
            </span>
          )}
        </button>
      ))}
    </div>
  );
}
