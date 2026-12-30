// The page's headline: the answer about the current query, in plain sentences.
import type { Answers } from "./answers";
import type { BoardRow, Status } from "./boardRows";
import type { SecurityFinding } from "./bridgeTypes";
import { BOARD } from "./answers.ts";
import { dialectLabel } from "./dialects.ts";
import type { Facts } from "./treeRows";

export type Tone = "name" | "danger" | "warn" | "ok";
export interface Piece {
  text: string;
  tone?: Tone;
}

const NUMBERS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight"];
const count = (n: number) => NUMBERS[n] ?? String(n);
const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** "a, b and c", with at most `max` names. */
function names(list: string[], max = 3): Piece[] {
  const shown = list.length > max ? list.slice(0, max - 1) : list;
  const rest = list.length - shown.length;
  const all = [...shown.map((text): Piece => ({ text, tone: "name" })), ...(rest ? [{ text: `${rest} more` }] : [])];
  return all.flatMap((piece, i) => (i === 0 ? [piece] : [{ text: i === all.length - 1 ? " and " : ", " }, piece]));
}

export type BoardCount = Record<Exclude<Status, "source">, number>;

export function countBoard(rows: BoardRow[]): BoardCount {
  const counts = { same: 0, changed: 0, check: 0, none: 0 };
  for (const { status } of rows) if (status !== "source") counts[status]++;
  return counts;
}

function boardSentence({ same, changed, check, none }: BoardCount, many: boolean): Piece[] {
  const total = same + changed + check + none;
  const all = total === BOARD.length;
  const of = `of the ${all ? "" : "other "}${count(total)} databases`;
  if (same === total) return [{ text: ` Nothing has to change for ${all ? "any of the" : "the other"} ${count(total)} databases.` }];
  const have = many ? "have" : "has";
  const claims = [
    { n: changed, first: `${have} to change for`, then: "" },
    { n: check, first: "may have to change for", then: "may have to for" },
    { n: none, first: "can't be converted for", then: "can't be converted for" },
  ].filter((c) => c.n > 0);
  return [
    { text: many ? " They " : " It " },
    ...claims.flatMap(({ n, first, then }, i): Piece[] => [
      { text: `${i === 0 ? first : `${i === claims.length - 1 ? " and" : ","} ${then}`} ` },
      { text: i > 0 ? count(n) : n === total && first.startsWith("can't") ? `any ${of}` : `${n === total ? "all" : count(n)} ${of}`, tone: "warn" },
    ]),
    { text: "." },
  ];
}

/** The critical and high findings. Several statements are normal in a script, so on their own they are only a note. */
export function seriousOf(findings: SecurityFinding[]): SecurityFinding[] {
  const list = findings.filter((f) => /^(?:critical|high)$/i.test(f.severity));
  return list.some((f) => f.pattern !== "STACKED_QUERY") ? list : [];
}

/** Sentences about valid SQL. `board` is null until every dialect was tried. */
export function headline(answers: Answers, facts: Facts, board: BoardCount | null): Piece[] {
  const many = facts.statements !== 1;
  const label = answers.dialect === "generic" ? "SQL" : dialectLabel(answers.dialect);
  const pieces: Piece[] = [{ text: many ? `These ${count(facts.statements)} ${label} statements` : `This ${label} ${facts.writes.length || facts.creates.length || facts.drops.length ? "statement" : "query"}` }];
  const s = many ? "" : "s";
  const acts = ([[`read${s}`, facts.reads], [many ? "change" : "changes", facts.writes], [`create${s}`, facts.creates], [`drop${s}`, facts.drops]] as const).filter(([, list]) => list.length > 0);
  if (acts.length === 0) pieces.push({ text: many ? " touch no tables" : " touches no tables" });
  acts.forEach(([verb, list], i) => {
    pieces.push({ text: `${i === 0 ? " " : i === acts.length - 1 ? " and " : ", "}${verb} ` }, ...names(list));
  });
  pieces.push({ text: "." });
  if (board) pieces.push(...boardSentence(board, many));

  const findings = answers.analysis?.security?.findings ?? [];
  const serious = seriousOf(findings).length;
  if (serious > 0) pieces.push({ text: " " }, { text: `${capital(count(serious))} serious security ${serious === 1 ? "finding" : "findings"}.`, tone: "danger" });
  else if (findings.length > 0) pieces.push({ text: " " }, { text: `${capital(count(findings.length))} security ${findings.length === 1 ? "note" : "notes"}.`, tone: "warn" });
  return pieces;
}

export const problemHeadline = (answers: Answers): Piece[] => {
  const { message, span } = answers.problem ?? { message: "", span: null };
  const label = answers.dialect === "generic" ? "SQL" : dialectLabel(answers.dialect);
  return [{ text: "This isn't valid " }, { text: label }, { text: ": " }, { text: message, tone: "danger" }, { text: span ? ` on line ${span.line}.` : "." }];
};
