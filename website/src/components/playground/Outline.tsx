'use client';
import { memo, useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { reducedMotion } from "@/lib/motion";
import type { SqlRange } from "./astLink";
import { nodeAt, type OutlineNode } from "./treeRows";

const OPEN_DEPTH = 1;
/** Rows drawn at first. A long script has thousands. */
const PAGE = 150;

interface OutlineProps {
  rows: OutlineNode[];
  /** The cursor's offset in the SQL, or null. */
  caret: number | null;
  onLink: (range: SqlRange | null) => void;
}

/** The syntax tree. One tab stop; arrow keys move, open and close, as in a file tree. */
export const Outline = memo(function Outline({ rows, caret, onLink }: OutlineProps) {
  // Rows whose state differs from the default, by path, so edits keep what was opened.
  const [toggled, setToggled] = useState<ReadonlySet<string>>(new Set());
  const [focused, setFocused] = useState("Statements[0]");
  const [limit, setLimit] = useState(PAGE);
  const treeRef = useRef<HTMLDivElement>(null);
  const isOpen = (row: OutlineNode) => row.size > 0 && row.depth < OPEN_DEPTH !== toggled.has(row.path);

  const visible: OutlineNode[] = [];
  for (let i = 0; i < rows.length; ) {
    visible.push(rows[i]);
    i += isOpen(rows[i]) ? 1 : rows[i].size + 1;
  }
  const shown = visible.slice(0, limit);

  // The node at the cursor, or the closest row above it that is showing.
  const active = useMemo(() => {
    const at = caret === null ? -1 : nodeAt(rows, caret);
    return at < 0 ? null : rows[at].path;
  }, [rows, caret]);
  const activeRow = active === null ? undefined : [...shown].reverse().find((r) => active === r.path || active.startsWith(`${r.path}.`) || active.startsWith(`${r.path}[`));

  useEffect(() => {
    const tree = treeRef.current;
    const row = activeRow && tree?.querySelector<HTMLElement>("[data-active]");
    if (!tree || !row || (row.offsetTop >= tree.scrollTop && row.offsetTop + row.offsetHeight <= tree.scrollTop + tree.clientHeight)) return;
    tree.scrollTo({ top: row.offsetTop - tree.clientHeight / 2, behavior: reducedMotion() ? "auto" : "smooth" });
  }, [activeRow]);

  const toggle = (row: OutlineNode) => {
    if (row.size === 0) return;
    const next = new Set(toggled);
    if (!next.delete(row.path)) next.add(row.path);
    setToggled(next);
  };

  const focus = (row: OutlineNode | undefined) => {
    if (!row) return;
    setFocused(row.path);
    treeRef.current?.querySelector<HTMLElement>(`[data-path="${CSS.escape(row.path)}"]`)?.focus();
  };

  const tabStop = shown.some((r) => r.path === focused) ? focused : shown[0]?.path;

  const onKeyDown = (e: KeyboardEvent) => {
    const i = shown.findIndex((r) => r.path === tabStop);
    const row = shown[i];
    if (!row || e.ctrlKey || e.metaKey || e.altKey) return;
    switch (e.key) {
      case "ArrowDown": focus(shown[i + 1]); break;
      case "ArrowUp": focus(shown[i - 1]); break;
      case "Home": focus(shown[0]); break;
      case "End": focus(shown.at(-1)); break;
      case "ArrowRight":
        if (row.size > 0 && !isOpen(row)) toggle(row);
        else if (row.size > 0) focus(shown[i + 1]);
        break;
      case "ArrowLeft":
        if (isOpen(row)) toggle(row);
        else focus(shown.slice(0, i).reverse().find((r) => r.depth < row.depth));
        break;
      case "Enter":
      case " ": toggle(row); break;
      default: return;
    }
    e.preventDefault();
  };

  return (
    <>
      <div
        ref={treeRef}
        role="tree"
        aria-label="Syntax tree"
        onKeyDown={onKeyDown}
        onPointerLeave={() => {
          onLink(null);
        }}
        className="relative -mx-2 overflow-auto sm:max-h-[26rem] overscroll-x-contain"
      >
        {shown.map((row) => {
          const open = isOpen(row);
          return (
            <div
              key={row.path}
              role="treeitem"
              aria-level={row.depth + 1}
              aria-expanded={row.size > 0 ? open : undefined}
              aria-selected={row === activeRow}
              data-path={row.path}
              data-active={row === activeRow || undefined}
              tabIndex={row.path === tabStop ? 0 : -1}
              onClick={() => {
                setFocused(row.path);
                onLink(row.range); // A tap does not focus the row in Safari.
                toggle(row);
              }}
              onFocus={() => {
                onLink(row.range);
              }}
              onBlur={() => {
                onLink(null);
              }}
              // Not on enter, which also fires when a row scrolls under a resting pointer.
              // A moving finger is scrolling, not pointing.
              onPointerMove={(e) => {
                if (e.pointerType !== "touch") onLink(row.range);
              }}
              style={{ paddingLeft: `${0.5 + row.depth * 1.125}rem` }}
              className="flex min-h-8 cursor-default select-none items-center gap-2 rounded-md pr-2 text-sm transition-colors -outline-offset-2 hover:bg-fg/[0.06] data-active:bg-accent/15 pointer-coarse:min-h-11"
            >
              <svg className={`pg-chevron h-3 w-3 shrink-0 text-fg-subtle ${row.size > 0 ? "" : "invisible"}`} data-open={open || undefined} fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" viewBox="0 0 24 24" aria-hidden="true">
                <path d="M9 5l7 7-7 7" />
              </svg>
              {row.field && <span className="shrink-0 text-fg-muted">{row.field}</span>}
              <span className="shrink-0 font-medium text-fg">{row.type}</span>
              {row.detail && <span className="truncate font-mono text-xs text-accent">{row.detail}</span>}
            </div>
          );
        })}
      </div>
      {visible.length > limit && (
        <button
          type="button"
          onClick={() => {
            setLimit(limit + PAGE);
          }}
          className="pressable mt-1 self-start rounded-md py-2 text-sm text-accent hover:underline"
        >
          Show {Math.min(PAGE, visible.length - limit)} more of {visible.length - limit} rows
        </button>
      )}
    </>
  );
});
