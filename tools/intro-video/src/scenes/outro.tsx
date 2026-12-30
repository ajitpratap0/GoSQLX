import { Img, Rect, Txt, makeScene2D } from '@motion-canvas/2d';
import { all, createRef, delay, sequence, waitFor } from '@motion-canvas/core';
import mark from '../../../../.github/assets/mark.svg?url';
import { highlightGoLine } from '../../../../website/src/lib/go-highlight';
import { addCaption } from '../caption';
import { COLORS, MONO, SANS, charWidth, colorOf } from '../style';

const CODE = [
  'tree, err := gosqlx.ParseTree(ctx,',
  '    "SELECT name FROM users WHERE age > 18")',
  '',
  'fmt.Println(tree.Tables()) // [users]',
];
const SIZE = 32;
const LEFT = -460;

export default makeScene2D(function* (view) {
  view.fill(COLORS.bg);
  const say = addCaption(view);

  const code = createRef<Rect>();
  view.add(
    <Rect ref={code} y={10} width={1020} height={310} radius={16} fill={COLORS.panel} stroke={COLORS.line} lineWidth={2} opacity={0} />,
  );
  const lines = CODE.map((line, row) => {
    let column = 0;
    return highlightGoLine(line).map((segment) => {
      const x = LEFT + column * charWidth(SIZE);
      column += segment.text.length;
      // Drawn text drops leading spaces, so place each piece after its own.
      const indent = segment.text.length - segment.text.trimStart().length;
      return (
        <Txt text={segment.text.trimStart()} x={x + indent * charWidth(SIZE)} y={(row - 1.5) * 58} offset={[-1, 0]} fontFamily={MONO} fontSize={SIZE} fill={colorOf(segment.cls)} opacity={0} />
      ) as Txt;
    });
  });
  lines.flat().forEach((node) => code().add(node));
  yield* all(
    say('All in a few lines of Go'),
    code().opacity(1, 0.4),
    delay(0.3, sequence(0.3, ...lines.map((line) => all(...line.map((node) => node.opacity(1, 0.35)))))),
  );
  yield* waitFor(2.2);

  const end = createRef<Rect>();
  view.add(
    <Rect ref={end} opacity={0}>
      <Img src={mark} y={-120} width={120} height={120} />
      <Txt text="GoSQLX" y={-10} fontFamily={SANS} fontWeight={600} fontSize={64} fill={COLORS.fg} />
      <Rect y={90} width={880} height={76} radius={12} fill={COLORS.panel} stroke={COLORS.line} lineWidth={2}>
        <Txt text="go get github.com/ajitpratap0/GoSQLX" fontFamily={MONO} fontSize={32} fill={COLORS.fg} />
      </Rect>
      <Txt text="Try it in your browser at gosqlx.dev" y={180} fontFamily={SANS} fontSize={28} fill={COLORS.muted} />
    </Rect>,
  );
  yield* all(code().opacity(0, 0.3), say(''), delay(0.3, all(end().opacity(1, 0.5), end().y(16).y(0, 0.5))));
  yield* waitFor(2.8);
});
