'use client';
import DialectSelect, { dialectLabel } from "./DialectSelect";
import { SqlOutput, type SqlOutputData } from "./FormatTab";
import type { HighlightSource } from "./editorHighlight";

interface TranspileTabProps {
  data: SqlOutputData;
  /** Source dialect, chosen in the toolbar above the editor. */
  from: string;
  to: string;
  onToChange: (value: string) => void;
  /** Colours the output in the target dialect. */
  highlighter: HighlightSource | null;
}

/**
 * Rewrites the editor's SQL from one dialect to another with gosqlx.Transpile:
 * identifier quotes, string escapes and operators such as ^ are retargeted,
 * and SQL the target cannot express is reported as an error.
 */
export default function TranspileTab({ data, from, to, onToChange, highlighter }: TranspileTabProps) {
  const toolbar = (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-border px-4 py-2">
      <DialectSelect id="transpile-to" label={`${dialectLabel(from)} to`} value={to} onChange={onToChange} />
      <span className="text-xs text-fg-muted">Comments are not kept.</span>
    </div>
  );

  return (
    <SqlOutput
      data={data}
      label="Transpiled SQL"
      errorTitle="Transpile Error"
      emptyText="Write a SQL query to transpile it."
      highlighter={highlighter}
      toolbar={toolbar}
    />
  );
}
