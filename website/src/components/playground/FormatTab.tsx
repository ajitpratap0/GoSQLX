'use client';
import type { ReactNode } from "react";
import CopyAction from "./CopyAction";
import SqlEditor from "./SqlEditor";
import { EmptyNotice, ErrorNotice, PaneHeader } from "./ResultParts";
import type { TextData } from "./bridgeTypes";
import type { HighlightSource } from "./editorHighlight";

/** Format or Transpile output: SQL text from the bridge, or the call's error. */
export type SqlOutputData = string | TextData | null;

interface SqlOutputProps {
  data: SqlOutputData;
  /** Heading of the output pane, for example "Formatted SQL". */
  label: string;
  /** Title of the error notice, for example "Format Error". */
  errorTitle: string;
  /** Shown when there is no result yet. */
  emptyText: string;
  /** Colours the output like the input. */
  highlighter: HighlightSource | null;
  /** Optional controls above the output, such as a dialect select. */
  toolbar?: ReactNode;
}

/** Read-only SQL output with a copy button, shared by the Format and Transpile tabs. */
export function SqlOutput({ data, label, errorTitle, emptyText, highlighter, toolbar }: SqlOutputProps) {
  const text = data ? (typeof data === "string" ? data : data.result ?? null) : null;
  const error = data && typeof data !== "string" ? data.error : undefined;

  let body: ReactNode;
  if (!data) {
    body = <EmptyNotice>{emptyText}</EmptyNotice>;
  } else if (error) {
    body = (
      <div className="p-4">
        <ErrorNotice title={errorTitle} message={error} polite />
      </div>
    );
  } else {
    body = (
      <>
        <PaneHeader title={label}>
          <CopyAction text={() => text ?? ""} label={`Copy ${label.toLowerCase()} to clipboard`} />
        </PaneHeader>
        <div className="min-h-0 flex-1 py-2">
          <SqlEditor
            value={text ?? ""}
            onChange={() => {}}
            readOnly
            wrap
            minHeight="200px"
            ariaLabel={label}
            highlighter={highlighter}
          />
        </div>
      </>
    );
  }

  return (
    <div className="flex h-full flex-col">
      {toolbar}
      {body}
    </div>
  );
}

interface FormatTabProps {
  data: SqlOutputData;
  highlighter: HighlightSource | null;
}

/**
 * Formatted SQL for the selected dialect. Comments and optimizer hints are
 * kept; SQL whose comments cannot be placed faithfully is reported as an error.
 */
export default function FormatTab({ data, highlighter }: FormatTabProps) {
  return (
    <SqlOutput
      data={data}
      label="Formatted SQL"
      errorTitle="Format Error"
      emptyText="Write a SQL query to see it formatted."
      highlighter={highlighter}
    />
  );
}
