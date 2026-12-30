import { Line, Rect, Txt, makeScene2D } from '@motion-canvas/2d';
import { all, createSignal, delay, easeOutCubic, linear, sequence, waitFor } from '@motion-canvas/core';
import { buildTree } from '../../../../website/src/components/playground/gifScenes';
import demos from '../../../../website/src/generated/home-demos.json';
import { highlightSql } from '../../../../website/src/lib/sql-highlight';
import { addCaption } from '../caption';
import { COLORS, MONO, SANS, charWidth, colorOf } from '../style';

const { sql, tokens, ast } = demos.parse;
const SIZE = 40;
const CHAR = charWidth(SIZE);
const TREE_SQL_Y = -150;
const LABEL_SIZE = 18;
const PAD = 28;
const GAP = 12;

/** Where each tree row is drawn: the clauses in a row, the condition's two sides below it. */
const NODES = [
  { x: 0, y: -10 },
  { x: -430, y: 120 },
  { x: -110, y: 120 },
  { x: 280, y: 120 },
  { x: 120, y: 260 },
  { x: 440, y: 260 },
];
const PARENTS = [-1, 0, 0, 0, 3, 3];

const colorAt = (offset: number) => {
  let end = 0;
  return colorOf(highlightSql(sql).find((s) => (end += s.text.length) > offset)?.cls ?? '');
};

export default makeScene2D(function* (view) {
  view.fill(COLORS.bg);
  const say = addCaption(view);
  const { rows } = buildTree(ast, sql);
  if (rows.length !== NODES.length) throw new Error('The demo query changed; place its tree nodes again.');

  // 1. The query is typed.
  const sqlY = createSignal(0);
  const typed = createSignal(0);
  const left = (-sql.length * CHAR) / 2;
  const words = tokens.map((token) => {
    const x = left + token.start * CHAR;
    return (
      <Txt
        text={() => token.text.slice(0, Math.max(0, Math.round(typed()) - token.start))}
        x={x}
        y={sqlY}
        offset={[-1, 0]}
        fontFamily={MONO}
        fontSize={SIZE}
        fill={COLORS.fg}
        zIndex={2}
      />
    ) as Txt;
  });
  const cursor = (
    <Rect width={3} height={48} fill={COLORS.accent} y={sqlY} x={() => left + Math.round(typed()) * CHAR + 3} />
  ) as Rect;
  view.add([...words, cursor]);
  yield* all(say('Start with plain SQL'), delay(0.3, typed(sql.length, 1.5, linear)));
  yield* waitFor(0.6);

  // 2. The words spread out into labelled tokens.
  const widths = tokens.map((t) => Math.max(t.text.length * CHAR, t.type.length * charWidth(LABEL_SIZE)) + PAD);
  const total = widths.reduce((a, b) => a + b, 0) + GAP * (tokens.length - 1);
  let x = -total / 2;
  const chips = tokens.map((token, i) => {
    const center = x + widths[i] / 2;
    x += widths[i] + GAP;
    const box = (
      <Rect x={center} y={sqlY} width={widths[i]} height={68} radius={10} fill={COLORS.panel} stroke={COLORS.line} lineWidth={2} opacity={0} />
    ) as Rect;
    const label = (
      <Txt text={token.type} x={center} y={() => sqlY() + 56} fontFamily={MONO} fontSize={LABEL_SIZE} fill={COLORS.muted} opacity={0} />
    ) as Txt;
    return { center, box, label };
  });
  view.add(chips.flatMap((c) => [c.box, c.label]));
  cursor.remove();
  yield* all(
    say('GoSQLX splits it into tokens'),
    sequence(
      0.07,
      ...words.map((word, i) =>
        all(
          word.x(chips[i].center - (tokens[i].text.length * CHAR) / 2, 0.6),
          word.fill(colorAt(tokens[i].start), 0.6),
          delay(0.2, all(chips[i].box.opacity(1, 0.4), chips[i].label.opacity(1, 0.4))),
        ),
      ),
    ),
  );
  yield* waitFor(1.2);

  // 3. Each name, value and operator moves to its place in the tree.
  const WIDTH = 250;
  const HEIGHT = 84;
  const nodes = rows.map((row, i) => {
    const at = NODES[i];
    const root = i === 0;
    const parent = NODES[root ? 0 : PARENTS[i]];
    const edge = root ? null : ((
      <Line
        points={[
          [parent.x, parent.y + HEIGHT / 2 - (PARENTS[i] === 0 ? 14 : 0)],
          [parent.x, at.y - HEIGHT / 2 - 22],
          [at.x, at.y - HEIGHT / 2 - 22],
          [at.x, at.y - HEIGHT / 2],
        ]}
        radius={12}
        stroke={COLORS.line}
        lineWidth={2}
        end={0}
        zIndex={-1}
      />
    ) as Line);
    const box = (
      <Rect x={at.x} y={at.y} width={WIDTH} height={root ? HEIGHT - 28 : HEIGHT} radius={10} fill={COLORS.panel} stroke={root ? COLORS.accent : COLORS.line} lineWidth={2} opacity={0} />
    ) as Rect;
    const type = (
      <Txt text={row.type} x={at.x} y={root ? at.y : at.y - 20} fontFamily={SANS} fontSize={20} fontWeight={root ? 600 : 400} fill={root ? COLORS.fg : COLORS.muted} opacity={0} />
    ) as Txt;
    const from = tokens.findIndex((t) => t.text === row.detail);
    return { at, edge, box, type, from, detail: row.detail };
  });
  view.add(nodes.flatMap((n) => [...(n.edge ? [n.edge] : []), n.box, n.type]));

  const used = new Set(nodes.map((n) => n.from));
  yield* all(
    say('Then it builds the syntax tree'),
    sqlY(TREE_SQL_Y, 0.6),
    ...words.flatMap((word, i) => (used.has(i) ? [] : [word.opacity(0.35, 0.5)])),
    ...chips.flatMap((c) => [c.label.opacity(0, 0.4), c.box.opacity(0.45, 0.4)]),
    delay(0.4, sequence(
      0.28,
      ...nodes.map((node) =>
        all(
          ...(node.edge ? [node.edge.end(1, 0.45, easeOutCubic)] : []),
          delay(0.15, all(node.box.opacity(1, 0.4), node.type.opacity(1, 0.4))),
          ...(node.from < 0
            ? []
            : [
                delay(
                  0.1,
                  all(
                    words[node.from].x(node.at.x - (node.detail.length * charWidth(28)) / 2, 0.7),
                    words[node.from].y(node.at.y + 16, 0.7),
                    words[node.from].fontSize(28, 0.7),
                  ),
                ),
              ]),
        ),
      ),
    )),
  );
  yield* waitFor(2);
  yield* view.opacity(0, 0.35);
});
