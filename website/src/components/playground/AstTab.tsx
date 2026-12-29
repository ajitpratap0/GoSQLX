'use client';
import { createContext, useContext, useEffect, useMemo, useRef, useState } from "react";
import { reducedMotion } from "@/lib/motion";
import { childPath, nodeRange, type SqlRange } from "./astLink";
import CopyAction, { PANE_ACTION } from "./CopyAction";
import { EmptyNotice, ErrorNotice, PaneHeader } from "./ResultParts";
import SaveGif, { type SaveGifProps } from "./SaveGif";
import { astNodeType, astVisibleKeys, type AstResult } from "./astJson";

interface AstLink {
  sql: string;
  /** Path of the node at the editor's cursor. */
  activePath: string | null;
  /** Called with a node's place in the SQL while it is pointed at or focused, then with null. */
  onLink: (range: SqlRange | null) => void;
}

interface TreeContext extends AstLink {
  /** Nodes deeper than this start collapsed. */
  openDepth: number;
}

const Tree = createContext<TreeContext | null>(null);

interface AstNodeProps {
  data: unknown;
  path?: string;
  depth?: number;
  label?: string;
  showEmpty?: boolean;
  compact?: boolean;
}

const DEFAULT_DEPTH = 3;

const ROW =
  "-ml-1 flex min-h-7 whitespace-nowrap items-center gap-1.5 rounded-md px-1 text-sm transition-colors hover:bg-fg/[0.07] duration-(--dur-press) data-active:bg-accent/[0.22] pointer-coarse:min-h-11";

function Chevron({ open }: { open: boolean }) {
  return (
    <svg className="pg-chevron h-3.5 w-3.5 shrink-0 text-fg-muted" data-open={open || undefined} fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" viewBox="0 0 24 24" aria-hidden="true">
      <path d="M9 6l6 6-6 6" />
    </svg>
  );
}

function TypeBadge({ type }: { type: string }) {
  const colors: Record<string, string> = {
    Select: "bg-info/20 text-info border-info/30",
    Insert: "bg-ok/20 text-ok border-ok/30",
    Update: "bg-accent-warm/20 text-accent-warm border-accent-warm/30",
    Delete: "bg-danger/20 text-danger border-danger/30",
    Create: "bg-violet/20 text-violet border-violet/30",
    From: "bg-cyan/20 text-cyan border-cyan/30",
    Where: "bg-warn/20 text-warn border-warn/30",
    Join: "bg-accent/20 text-accent border-accent/30",
  };

  const match = Object.keys(colors).find((k) => type.includes(k));
  const colorClass = match
    ? colors[match]
    : "bg-fg/10 text-fg-muted border-fg-subtle";

  return (
    <span
      className={`inline-block px-1.5 py-0.5 text-xs font-mono rounded border ${colorClass}`}
    >
      {type}
    </span>
  );
}

function AstNode({ data, path = "", depth = 0, label, showEmpty = false, compact = false }: AstNodeProps) {
  const tree = useContext(Tree);
  const [collapsed, setCollapsed] = useState(depth > (tree?.openDepth ?? DEFAULT_DEPTH));
  // Branches unfold only for the visitor's own clicks, not when a new tree arrives.
  const [toggled, setToggled] = useState(false);
  const toggle = () => {
    setToggled(true);
    setCollapsed(!collapsed);
  };
  const activePath = tree?.activePath ?? null;
  // A closed row stands in for the nodes inside it.
  const active = activePath !== null && (activePath === path || (collapsed && activePath.startsWith(`${path}/`)));

  if (data === null || data === undefined) {
    return (
      <div className="min-h-6 pl-5 text-sm italic leading-6 text-fg-muted">
        {label && <span className="text-fg-muted mr-1">{label}:</span>}
        null
      </div>
    );
  }

  if (typeof data === "string" || typeof data === "number" || typeof data === "boolean") {
    return (
      <div className="min-h-6 pl-5 text-sm leading-6">
        {label && <span className="text-fg-muted mr-1">{label}:</span>}
        <span className="text-ok font-mono">
          {typeof data === "string" ? `"${data}"` : String(data)}
        </span>
      </div>
    );
  }

  if (Array.isArray(data)) {
    if (data.length === 0) {
      return (
        <div className="min-h-6 pl-5 text-sm leading-6">
          {label && <span className="text-fg-muted mr-1">{label}:</span>}
          <span className="text-fg-muted">[]</span>
        </div>
      );
    }

    return (
      <div>
        <button
          onClick={toggle}
          aria-expanded={!collapsed}
          aria-label={`${label ? label + " " : ""}list, ${data.length} items`}
          data-active={active || undefined}
          className={ROW}
        >
          <Chevron open={!collapsed} />
          {label && <span className="text-fg-muted">{label}:</span>}
          <span className="text-fg-muted">[{data.length}]</span>
        </button>
        {!collapsed && (
          <div data-unfold={toggled || undefined} className="pg-branch ml-[7px] border-l border-border pl-3">
            {data.map((item, i) => (
              <AstNode key={i} path={childPath(path, i)} data={item} depth={depth + 1} label={String(i)} showEmpty={showEmpty} compact={compact} />
            ))}
          </div>
        )}
      </div>
    );
  }

  if (typeof data === "object") {
    const obj = data as Record<string, unknown>;
    const keys = Object.keys(obj);
    const nodeType = astNodeType(obj);
    // The badge already shows the node type.
    const visibleKeys = astVisibleKeys(obj, showEmpty, compact).filter((key) => key !== "node_type");
    const link = () => {
      tree?.onLink(nodeRange(obj, tree.sql));
    };
    const unlink = () => {
      tree?.onLink(null);
    };

    if (keys.length === 0) {
      return (
        <div className="min-h-6 pl-5 text-sm leading-6">
          {label && <span className="text-fg-muted mr-1">{label}:</span>}
          <span className="text-fg-muted">{"{}"}</span>
        </div>
      );
    }

    return (
      <div>
        <button
          onClick={() => {
            link(); // A tap does not focus the row in Safari.
            toggle();
          }}
          aria-expanded={!collapsed}
          aria-label={`${label ? label + " " : ""}${nodeType ?? "object"}`}
          data-active={active || undefined}
          // Not on enter, which also fires when a row scrolls under a resting pointer.
          // A moving finger is scrolling, not pointing.
          onPointerMove={(e) => {
            if (e.pointerType !== "touch") link();
          }}
          onFocus={link}
          onPointerLeave={unlink}
          onBlur={unlink}
          className={ROW}
        >
          <Chevron open={!collapsed} />
          {label && <span className="text-fg-muted">{label}:</span>}
          {nodeType && <TypeBadge type={nodeType} />}
          {collapsed && (
            <span className="text-fg-muted">{visibleKeys.length === 1 ? "1 field" : `${visibleKeys.length} fields`}</span>
          )}
        </button>
        {!collapsed && (
          <div data-unfold={toggled || undefined} className="pg-branch ml-[7px] border-l border-border pl-3">
            {visibleKeys.map((key) => (
              <AstNode key={key} path={childPath(path, key)} data={obj[key]} depth={depth + 1} label={key} showEmpty={showEmpty} compact={compact} />
            ))}
          </div>
        )}
      </div>
    );
  }

  return null;
}

const isAstError = (data: AstResult): data is { error: string } => typeof data.error === "string";

interface AstTabProps {
  data: AstResult | null;
  /** What Save as GIF needs besides the AST. Null until the parser is ready. */
  gif: Omit<SaveGifProps, "ast"> | null;
  link: AstLink;
}

export default function AstTab({ data, gif, link }: AstTabProps) {
  // A new id rebuilds the tree, so every row starts from the chosen depth again.
  const [bulk, setBulk] = useState({ id: 0, openDepth: DEFAULT_DEPTH });
  const { sql, activePath, onLink } = link;
  const tree = useMemo(
    () => ({ sql, activePath, onLink, openDepth: bulk.openDepth }),
    [sql, activePath, onLink, bulk.openDepth],
  );

  // Follow the editor's cursor. Only the pane scrolls: on phones it is as tall as
  // the tree, so the page stays where the visitor is typing.
  const paneRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const pane = paneRef.current;
    const row = activePath === null ? null : pane?.querySelector("[data-active]");
    if (!pane || !row) return;
    const box = pane.getBoundingClientRect();
    const at = row.getBoundingClientRect();
    if (at.top >= box.top && at.bottom <= box.bottom) return;
    pane.scrollTo({
      top: pane.scrollTop + at.top - box.top - box.height / 2,
      behavior: reducedMotion() ? "auto" : "smooth",
    });
  }, [activePath]);

  if (!data) return <EmptyNotice>Write a SQL query to see its syntax tree.</EmptyNotice>;

  if (isAstError(data)) {
    return (
      <div className="p-4">
        <ErrorNotice title="Parse Error" message={data.error} polite />
      </div>
    );
  }

  const allOpen = bulk.openDepth === Infinity;
  return (
    <div className="flex h-full flex-col">
      <PaneHeader title="Syntax tree">
        <button
          type="button"
          onClick={() => {
            setBulk({ id: bulk.id + 1, openDepth: allOpen ? DEFAULT_DEPTH : Infinity });
          }}
          className={PANE_ACTION}
        >
          {allOpen ? "Collapse" : "Expand all"}
        </button>
        {gif && <SaveGif ast={data} {...gif} />}
        <CopyAction text={() => JSON.stringify(data, null, 2)} label="Copy AST JSON to clipboard" />
      </PaneHeader>
      <div ref={paneRef} className="min-h-0 flex-1 overflow-auto overscroll-x-contain p-4">
        <Tree value={tree}>
          <AstNode key={bulk.id} data={data} compact />
        </Tree>
        <p className="mt-6 text-xs text-fg-muted">
          Point at a node to find it in the SQL, or move the cursor in the SQL to find its node. Fields left out have their Go zero values.
        </p>
      </div>
    </div>
  );
}
