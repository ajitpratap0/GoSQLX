// One list of everything worth fixing, from the security scanner, the linter and the optimizer.
import type { Answers } from "./answers";
import { wordAt } from "./astLink.ts";
import type { EditorNotes } from "./editorNotes";
import { seriousOf } from "./answerText.ts";
import { nodeAt, type OutlineNode } from "./treeRows.ts";

export interface Place {
  line: number;
  column: number;
}

export interface Finding {
  key: string;
  kind: "Security" | "Lint" | "Speed";
  severity: string;
  title: string;
  detail: string;
  places: Place[];
}

const RANK = ["critical", "high", "error", "medium", "warning", "low", "info"];
const rank = (f: Finding) => RANK.indexOf(f.severity);

export function findingsOf({ analysis, lint }: Answers): Finding[] {
  const security = analysis?.security?.findings ?? [];
  const serious = new Set(seriousOf(security));
  const list: Finding[] = security.map((f, i) => ({
    key: `s${i}`,
    kind: "Security",
    severity: f.pattern === "STACKED_QUERY" && !serious.has(f) ? "medium" : f.severity.toLowerCase(),
    title: f.description,
    detail: f.pattern === "STACKED_QUERY" ? "Normal in a script. In a query built from user input, it means something was injected." : [f.risk, f.suggestion].filter(Boolean).join(". "),
    places: f.line ? [{ line: f.line, column: Math.max(1, f.column ?? 1) }] : [],
  }));

  // A rule that fires many times is one thing to fix.
  const rules = new Map<string, Finding>();
  for (const v of lint?.violations ?? []) {
    const places = v.line ? [{ line: v.line, column: Math.max(1, v.column ?? 1) }] : [];
    const known = rules.get(v.rule);
    if (known) known.places.push(...places);
    else rules.set(v.rule, { key: v.rule, kind: "Lint", severity: v.severity.toLowerCase() || "info", title: v.message, detail: v.suggestion ?? "", places });
  }
  for (const [rule, finding] of rules) {
    if (finding.places.length < 2) continue;
    finding.title = lint?.violations?.find((v) => v.rule === rule)?.rule_name ?? finding.title;
    finding.detail = `${finding.places.length} places`;
  }
  list.push(...rules.values());

  // The same advice about several names is one finding too.
  const advice = new Map<string, Finding>();
  analysis?.optimization?.suggestions.forEach((s, i) => {
    const same = s.message.replace(/"[^"]*"|'[^']*'|\d+/g, "?");
    const known = advice.get(same);
    if (known) {
      const more = Number(/\d+/.exec(known.detail)?.[0] ?? 0) + 1;
      known.detail = `And ${more} more like it`;
      return;
    }
    advice.set(same, { key: `o${i}`, kind: "Speed", severity: s.severity.toLowerCase(), title: s.message, detail: "", places: s.line && s.line * (s.column ?? 1) > 1 ? [{ line: s.line, column: Math.max(1, s.column ?? 1) }] : [] });
  });
  list.push(...advice.values());
  return list.sort((a, b) => rank(a) - rank(b));
}

/** The findings and the parse error, for the editor. */
export function notesOf(answers: Answers, findings: Finding[], rows: OutlineNode[]): EditorNotes {
  const { sql, problem } = answers;
  return {
    source: sql,
    marks: findings
      .filter((f) => f.kind === "Security")
      .flatMap((f) => f.places.map((p) => ({ place: p, tone: rank(f) <= 1 ? ("danger" as const) : ("warn" as const) })))
      .flatMap(({ place, tone }) => {
        const word = wordAt(sql, place.line, place.column);
        if (!word) return [];
        // Underline the whole condition or call, not only its first word.
        const node = rows[nodeAt(rows, word.from)];
        const whole = node?.range && /^(?:BinaryExpression|FunctionCall)$/.test(node.type) ? node.range : word;
        return [{ ...whole, tone }];
      }),
    message: problem?.span ? { line: problem.span.line, text: problem.message } : null,
  };
}
