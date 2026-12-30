'use client';
import { startTransition, useEffect, useRef, useState } from "react";
import samples from "@/generated/playground-sample.json";
import { answerBoard, answerQuery, type Answers } from "./answers";
import type { GoSQLXApi } from "./WasmLoader";

/** What the build computed for the examples. */
const SAMPLES = samples as unknown as Answers[];
export const SAMPLE = SAMPLES[0];

/** From this size on, the other dialects wait for a pause in typing. */
const LARGE = 6000;
const PAUSE = 500;

export interface AnswerState {
  /** The answers to the latest SQL that was checked. */
  current: Answers | null;
  /** The latest answers to valid SQL, kept while an edit is half done. */
  valid: Answers | null;
}

/**
 * Answers every question about the SQL each time it changes. Work for SQL that has changed since is dropped.
 */
export function useAnswers(api: GoSQLXApi | null, sql: string, dialect: string): AnswerState {
  const [state, setState] = useState<AnswerState>({ current: SAMPLE, valid: SAMPLE });
  const warm = useRef(false);

  useEffect(() => {
    if (!api || !sql.trim()) return;
    let stale = false;
    const isStale = () => stale;
    const show = (next: Answers) => {
      startTransition(() => {
        setState((prev) => ({ current: next, valid: next.problem ? prev.valid : next }));
      });
    };
    void (async () => {
      // The first parse also compiles the WebAssembly code, so its time says nothing about the parser.
      if (!warm.current) {
        await api.validate(sql, dialect).catch(() => null);
        for (let i = 0; i < 3; i++) await api.parseTimed(sql, dialect).catch(() => null);
        warm.current = true;
      }
      const answers = await answerQuery(api, sql, dialect, isStale);
      if (!answers) return;
      if (answers.problem) {
        show(answers);
        return;
      }
      if (sql.length > LARGE) {
        show(answers);
        await new Promise((resolve) => setTimeout(resolve, PAUSE));
        if (isStale()) return;
      }
      const board = await answerBoard(api, sql, dialect, isStale);
      if (board) show({ ...answers, board });
    })().catch((e: unknown) => {
      if (!stale) show({ ...SAMPLE, sql, dialect, ast: null, lint: null, analysis: null, formatted: null, board: null, problem: { message: e instanceof Error ? e.message : String(e), span: null, fix: null, validIn: [] } });
    });
    return () => {
      stale = true;
    };
  }, [api, sql, dialect]);

  // The examples have their answers at once, also while the parser is loading.
  if (state.current?.sql === sql && state.current.dialect === dialect) return state;
  const sample = SAMPLES.find((s) => s.sql === sql && s.dialect === dialect);
  return sample ? { current: sample, valid: sample.problem ? state.valid : sample } : state;
}
